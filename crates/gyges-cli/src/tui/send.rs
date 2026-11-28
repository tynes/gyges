//! Sending and shielding from the TUI: pure state machine for the modal's
//! [`Stage`]s. Rendering lives in [`super::send_ui`]; RPC execution lives in
//! [`super::send_task`].
//!
//! The order is the CLI's (interface.md CLI §2.5): a dry run proposes, the
//! proposal is shown and confirmed, and only then does the real request
//! start. The real request runs on a connection of its own
//! ([`super::send_task`]) that lives as long as the send.

use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent};
use gyges_proto::v1::{
    Amount, InspectAddressResponse, Pool, Proposal, SendTransactionRequest, ShieldFundsRequest,
    SignatureKind, SignatureRequired, SigningMode, SpendOptions,
};
use gyges_qr::{DEFAULT_FPS, Frames};

use crate::amount::{ParsedAmount, parse_amount, parse_memo, parse_zatoshis};
use crate::display::pool_name;
use crate::send_flow::{FeedOutcome, SendOrShield, UrAnswerCollector};

use super::app::{Action, App, Level};
use super::input::{Secret, paste_single_line, push_char};

/// How long typing pauses before the recipient is checked.
const INSPECT_AFTER: Duration = Duration::from_millis(300);
/// Maximum Unicode characters accepted in any form text field.
const MAX_FIELD_CHARS: usize = 1024;
/// Maximum Unicode characters accepted in a manual Keystone UR line.
const MAX_UR_LINE_CHARS: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flow {
    Send,
    Shield,
}

impl Flow {
    pub fn verb(self) -> &'static str {
        match self {
            Flow::Send => "Send",
            Flow::Shield => "Shield",
        }
    }
}

/// A validated request, both for the dry run and the real one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SendSpec {
    pub flow: Flow,
    pub key_id: String,
    pub to: String,
    pub amount: Option<ParsedAmount>,
    pub memo: Vec<u8>,
    pub via_tor: bool,
    pub output_pool: Pool,
    pub from_pools: Vec<Pool>,
    /// Shield only, in zatoshis; 0 is any.
    pub threshold: u64,
}

impl SendSpec {
    pub fn send_request(&self, dry_run: bool) -> SendTransactionRequest {
        let options =
            (self.output_pool != Pool::Unspecified || !self.from_pools.is_empty()).then(|| {
                SpendOptions {
                    output_pool: self.output_pool as i32,
                    from_pools: self.from_pools.iter().map(|p| *p as i32).collect(),
                    ..Default::default()
                }
            });
        SendTransactionRequest {
            key_id: self.key_id.clone(),
            to: self.to.clone(),
            amount: Some(
                self.amount
                    .map(ParsedAmount::to_proto)
                    .unwrap_or(Amount { value: None }),
            ),
            memo: self.memo.clone(),
            via_tor: self.via_tor,
            dry_run,
            session_token: Vec::new(),
            min_confirmations: 0,
            wait_for_mined: false,
            options,
        }
    }

    pub fn shield_request(&self, dry_run: bool) -> ShieldFundsRequest {
        ShieldFundsRequest {
            key_id: self.key_id.clone(),
            threshold: i64::try_from(self.threshold).unwrap_or(i64::MAX),
            dry_run,
            session_token: Vec::new(),
            wait_for_mined: false,
        }
    }

    pub fn to_request(&self, dry_run: bool) -> SendOrShield {
        match self.flow {
            Flow::Send => SendOrShield::Send(self.send_request(dry_run)),
            Flow::Shield => SendOrShield::Shield(self.shield_request(dry_run)),
        }
    }
}

/// What the form asks for, in focus order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field {
    To,
    Amount,
    Memo,
    Pool,
    From,
    ViaTor,
    Threshold,
}

/// `--pool`: the recipient's receiver to pay.
pub(super) const OUT_POOLS: [(Pool, &str); 4] = [
    (Pool::Unspecified, "the address decides"),
    (Pool::Ironwood, "ironwood"),
    (Pool::Sapling, "sapling"),
    (Pool::Transparent, "transparent"),
];

/// `--from-pool`: where the funds come from.
pub(super) const FROM_POOLS: [(Option<Pool>, &str); 5] = [
    (None, "any pool the key spends"),
    (Some(Pool::Ironwood), "ironwood only"),
    (Some(Pool::Orchard), "orchard only"),
    (Some(Pool::Sapling), "sapling only"),
    (Some(Pool::Transparent), "transparent only"),
];

#[derive(Debug, Clone)]
pub struct Form {
    pub flow: Flow,
    pub key_id: String,
    pub to: String,
    pub amount: String,
    pub memo: String,
    pub out_pool: usize,
    pub from: usize,
    pub via_tor: bool,
    pub threshold: String,
    pub focus: Field,
    /// The last `InspectAddress` answer, for the address it was asked about.
    pub inspect: Option<(String, Result<InspectAddressResponse, String>)>,
    pub(super) inspect_due: Option<Instant>,
    pub error: Option<String>,
}

impl Form {
    pub fn new(flow: Flow, key_id: String) -> Self {
        Self {
            flow,
            key_id,
            to: String::new(),
            amount: String::new(),
            memo: String::new(),
            out_pool: 0,
            from: 0,
            via_tor: false,
            threshold: String::new(),
            focus: match flow {
                Flow::Send => Field::To,
                Flow::Shield => Field::Threshold,
            },
            inspect: None,
            inspect_due: None,
            error: None,
        }
    }

    pub fn fields(&self) -> &'static [Field] {
        match self.flow {
            Flow::Send => &[
                Field::To,
                Field::Amount,
                Field::Memo,
                Field::Pool,
                Field::From,
                Field::ViaTor,
            ],
            Flow::Shield => &[Field::Threshold],
        }
    }

    fn text_mut(&mut self) -> Option<&mut String> {
        match self.focus {
            Field::To => Some(&mut self.to),
            Field::Amount => Some(&mut self.amount),
            Field::Memo => Some(&mut self.memo),
            Field::Threshold => Some(&mut self.threshold),
            Field::Pool | Field::From | Field::ViaTor => None,
        }
    }

    fn edited(&mut self, now: Instant) {
        self.error = None;
        if self.focus == Field::To {
            self.inspect_due = Some(now + INSPECT_AFTER);
        }
    }

    fn move_focus(&mut self, delta: isize) {
        let f = self.fields();
        let at = f.iter().position(|x| *x == self.focus).unwrap_or(0) as isize;
        self.focus = f[(at + delta).rem_euclid(f.len() as isize) as usize];
    }

    /// The inspection of the address now in the field, if it is in.
    pub fn inspected(&self) -> Option<&Result<InspectAddressResponse, String>> {
        match &self.inspect {
            Some((addr, r)) if *addr == self.to.trim() => Some(r),
            _ => None,
        }
    }

    /// The request the fields make, or what is wrong with them.
    pub fn validate(&self) -> Result<SendSpec, String> {
        let mut spec = SendSpec {
            flow: self.flow,
            key_id: self.key_id.clone(),
            to: self.to.trim().to_string(),
            amount: None,
            memo: Vec::new(),
            via_tor: self.via_tor,
            output_pool: OUT_POOLS[self.out_pool].0,
            from_pools: FROM_POOLS[self.from].0.into_iter().collect(),
            threshold: 0,
        };
        if self.flow == Flow::Shield {
            let t = self.threshold.trim();
            if !t.is_empty() {
                spec.threshold = parse_zatoshis(t).map_err(|e| format!("threshold: {e}"))?;
            }
            return Ok(spec);
        }
        if spec.to.is_empty() {
            return Err("enter the recipient's address".into());
        }
        if let Some(Ok(i)) = self.inspected()
            && !i.valid
        {
            return Err(format!("the address is not valid: {}", i.error));
        }
        spec.amount = Some(parse_amount(&self.amount).map_err(|e| format!("amount: {e}"))?);
        if !self.memo.is_empty() {
            if let Some(Ok(i)) = self.inspected()
                && i.kind() != gyges_proto::v1::AddressKind::Unified
                && i.kind() != gyges_proto::v1::AddressKind::Sapling
            {
                return Err("a memo goes to shielded recipients only".into());
            }
            spec.memo = parse_memo(&self.memo).map_err(|e| format!("memo: {e}"))?.0;
        }
        Ok(spec)
    }
}

/// The Keystone half of a signature in progress.
#[derive(Debug)]
pub struct KeystoneSign {
    pub session_id: String,
    pub kind: SignatureKind,
    /// The UR type of the device's answer.
    pub answer: &'static str,
    /// The request as sent, so a camera catching it can be told apart.
    pub payload: Vec<u8>,
    pub frames: Frames,
    /// The frame on screen, as QR text lines.
    pub qr: Vec<String>,
    next_frame_at: Instant,
    pub collector: UrAnswerCollector,
    /// Typed frames not yet fed to the collector.
    pub line: String,
    pub scanning: bool,
    /// The camera's `(resolved, total)` fragments.
    pub scan_progress: (usize, usize),
    pub busy: bool,
    pub error: Option<String>,
}

impl KeystoneSign {
    fn new(req: &SignatureRequired, now: Instant) -> Result<Self, String> {
        let kind = req.kind();
        let (_, answer) = crate::keystone::ur_types(kind).map_err(|e| e.message())?;
        let frames = crate::keystone::frames(kind, &req.payload).map_err(|e| e.message())?;
        let mut s = Self {
            session_id: req.session_id.clone(),
            kind,
            answer,
            payload: req.payload.clone(),
            frames,
            qr: Vec::new(),
            next_frame_at: now,
            collector: UrAnswerCollector::new(answer),
            line: String::new(),
            scanning: false,
            scan_progress: (0, 0),
            busy: false,
            error: None,
        };
        s.advance(now);
        Ok(s)
    }

    /// Show the next fountain frame when it is due.
    fn advance(&mut self, now: Instant) {
        if now < self.next_frame_at || (self.frames.is_single() && !self.qr.is_empty()) {
            return;
        }
        self.next_frame_at = now + Duration::from_millis(1000 / u64::from(DEFAULT_FPS.max(1)));
        match self
            .frames
            .next_frame()
            .and_then(|f| gyges_qr::render_frame(&f))
        {
            Ok(s) => self.qr = s.lines().map(str::to_string).collect(),
            Err(e) => self.error = Some(e.to_string()),
        }
    }

    /// Feed text holding frames; the answer's CBOR once it is complete.
    fn feed(&mut self, text: &str) -> Option<Vec<u8>> {
        let mut ignored = None;
        let outcome = self.collector.feed_lenient(text, |e| {
            ignored = Some(format!("ignored a frame: {e}"));
        });
        if let Some(msg) = ignored {
            self.error = Some(msg);
        }
        match outcome {
            FeedOutcome::Complete(cbor) => Some(cbor),
            FeedOutcome::NeedMore { .. } => None,
            FeedOutcome::WrongType { got, expected } => {
                self.error = Some(format!(
                    "that is ur:{got}, not the device's ur:{expected} answer (is that the request?)"
                ));
                None
            }
            FeedOutcome::Error(e) => {
                self.error = Some(e);
                None
            }
        }
    }
}

/// A signature the stream is waiting for.
#[derive(Debug)]
pub enum Signing {
    Passphrase {
        key_id: String,
        input: Secret,
        busy: bool,
        error: Option<String>,
    },
    Keystone(Box<KeystoneSign>),
}

/// The real request, while it runs.
#[derive(Debug)]
pub struct Running {
    pub spec: SendSpec,
    pub proposal: Proposal,
    pub progress: Vec<String>,
    pub txids: Vec<String>,
    pub signing: Option<Signing>,
}

#[derive(Debug)]
pub enum Stage {
    Form(Form),
    /// The dry run is out; `spec` is kept so confirmation never re-validates.
    Proposing {
        form: Form,
        spec: SendSpec,
    },
    Confirm {
        form: Form,
        spec: SendSpec,
        proposal: Proposal,
    },
    Running(Running),
    Done {
        verb: &'static str,
        txids: Vec<String>,
        error: Option<String>,
    },
}

/// What the send task tells the state.
#[derive(Debug)]
pub enum SendUpdate {
    DryRun(Result<Proposal, String>),
    Proving {
        pool: Pool,
        done: u32,
        total: u32,
    },
    NeedPassphrase {
        key_id: String,
    },
    PassphraseRefused(String),
    NeedKeystone(Box<SignatureRequired>),
    KeystoneRefused(String),
    Signed(u32),
    Broadcast {
        step: u32,
        txid: String,
    },
    TexQueued {
        step1: String,
        step2: String,
    },
    /// The stream ended; `Err` with why.
    Ended(Result<(), String>),
}

/// What the state tells a running send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendReply {
    Passphrase(Secret),
    Keystone(Vec<u8>),
    Cancel,
}

/// Side effects requested by a [`Stage`] transition.
#[derive(Debug, Default)]
pub struct SendEffects {
    pub actions: Vec<Action>,
    pub toast: Option<(Level, String)>,
}

/// Why the selected key cannot send here, if it cannot.
pub fn cannot_send(app: &App) -> Option<String> {
    let k = app.selected_key()?;
    if app.airgapped() {
        return Some(
            "Air-gapped daemon: build the transaction with `gyges pczt create` online.".into(),
        );
    }
    match k.signing_mode() {
        SigningMode::WatchOnly => Some(format!(
            "{} is watch-only: it cannot sign. Create a PCZT with `gyges pczt create` and sign it elsewhere.",
            k.key_id
        )),
        SigningMode::SignerOnly => Some(format!(
            "{} is signer-only: it has no wallet to spend.",
            k.key_id
        )),
        _ => None,
    }
}

impl Stage {
    pub fn on_tick(&mut self, now: Instant, send_id: u64) -> SendEffects {
        let mut effects = SendEffects::default();
        match self {
            Stage::Form(f) => {
                if f.inspect_due.is_some_and(|t| now >= t) {
                    f.inspect_due = None;
                    let to = f.to.trim().to_string();
                    if !to.is_empty() {
                        effects.actions.push(Action::Inspect {
                            id: send_id,
                            address: to,
                        });
                    }
                }
            }
            Stage::Running(Running {
                signing: Some(Signing::Keystone(k)),
                ..
            }) => k.advance(now),
            _ => {}
        }
        effects
    }

    pub fn on_inspected(&mut self, address: String, r: Result<InspectAddressResponse, String>) {
        if let Stage::Form(f) = self {
            f.inspect = Some((address, r));
        }
    }

    pub fn on_paste(&mut self, text: &str, now: Instant) -> SendEffects {
        let mut effects = SendEffects::default();
        match self {
            Stage::Form(f) => {
                if let Some(t) = f.text_mut()
                    && paste_single_line(t, text, MAX_FIELD_CHARS)
                {
                    f.edited(now);
                }
            }
            Stage::Running(Running {
                signing: Some(Signing::Keystone(k)),
                ..
            }) if !k.busy => {
                if let Some(cbor) = k.feed(text) {
                    k.busy = true;
                    effects.actions.push(Action::StopScan);
                    effects
                        .actions
                        .push(Action::Reply(SendReply::Keystone(cbor)));
                }
            }
            // A password manager pastes; a trailing newline is not part of it.
            Stage::Running(Running {
                signing:
                    Some(Signing::Passphrase {
                        input, busy: false, ..
                    }),
                ..
            }) => {
                input.paste(text);
            }
            _ => {}
        }
        effects
    }

    /// Consume `self` on a key press; returns `(next_stage, effects)`.
    pub fn on_key(
        self,
        k: KeyEvent,
        now: Instant,
        send_id: &mut u64,
    ) -> (Option<Self>, SendEffects) {
        let mut effects = SendEffects::default();
        let next = match self {
            Stage::Form(mut f) => match k.code {
                KeyCode::Esc => {
                    *send_id += 1;
                    None
                }
                KeyCode::Tab | KeyCode::Down => {
                    f.move_focus(1);
                    Some(Stage::Form(f))
                }
                KeyCode::BackTab | KeyCode::Up => {
                    f.move_focus(-1);
                    Some(Stage::Form(f))
                }
                KeyCode::Left | KeyCode::Right | KeyCode::Char(' ')
                    if matches!(f.focus, Field::Pool | Field::From | Field::ViaTor) =>
                {
                    let step: isize = if k.code == KeyCode::Left { -1 } else { 1 };
                    match f.focus {
                        Field::Pool => {
                            f.out_pool = (f.out_pool as isize + step)
                                .rem_euclid(OUT_POOLS.len() as isize)
                                as usize
                        }
                        Field::From => {
                            f.from = (f.from as isize + step).rem_euclid(FROM_POOLS.len() as isize)
                                as usize
                        }
                        _ => f.via_tor = !f.via_tor,
                    }
                    Some(Stage::Form(f))
                }
                KeyCode::Enter => match f.validate() {
                    Ok(spec) => {
                        *send_id += 1;
                        effects.actions.push(Action::DryRun {
                            id: *send_id,
                            spec: spec.clone(),
                        });
                        Some(Stage::Proposing { form: f, spec })
                    }
                    Err(e) => {
                        f.error = Some(e);
                        Some(Stage::Form(f))
                    }
                },
                KeyCode::Backspace => {
                    if let Some(t) = f.text_mut() {
                        t.pop();
                        f.edited(now);
                    }
                    Some(Stage::Form(f))
                }
                KeyCode::Char(c) => {
                    if let Some(t) = f.text_mut()
                        && push_char(t, c, MAX_FIELD_CHARS)
                    {
                        f.edited(now);
                    }
                    Some(Stage::Form(f))
                }
                _ => Some(Stage::Form(f)),
            },
            Stage::Proposing { form, spec } => match k.code {
                // The dry run signs nothing; its answer is dropped.
                KeyCode::Esc => {
                    *send_id += 1;
                    Some(Stage::Form(form))
                }
                _ => Some(Stage::Proposing { form, spec }),
            },
            Stage::Confirm {
                form,
                spec,
                proposal,
            } => match k.code {
                KeyCode::Enter | KeyCode::Char('y') => {
                    *send_id += 1;
                    effects.actions.push(Action::Execute {
                        id: *send_id,
                        spec: spec.clone(),
                    });
                    Some(Stage::Running(Running {
                        spec,
                        proposal,
                        progress: vec!["started".into()],
                        txids: Vec::new(),
                        signing: None,
                    }))
                }
                KeyCode::Esc | KeyCode::Char('n') => Some(Stage::Form(form)),
                _ => Some(Stage::Confirm {
                    form,
                    spec,
                    proposal,
                }),
            },
            Stage::Running(mut r) => {
                on_signing_key(&mut r, k, *send_id, &mut effects);
                Some(Stage::Running(r))
            }
            Stage::Done { .. } if matches!(k.code, KeyCode::Enter | KeyCode::Esc) => None,
            other => Some(other),
        };
        (next, effects)
    }

    pub fn on_scan_progress(&mut self, fragments: (usize, usize)) {
        if let Stage::Running(Running {
            signing: Some(Signing::Keystone(ks)),
            ..
        }) = self
        {
            ks.scan_progress = fragments;
        }
    }

    pub fn on_scanned(&mut self, r: Result<Vec<u8>, String>) -> SendEffects {
        let mut effects = SendEffects::default();
        if let Stage::Running(Running {
            signing: Some(Signing::Keystone(ks)),
            ..
        }) = self
        {
            ks.scanning = false;
            match r {
                Ok(cbor) if !ks.busy => {
                    ks.busy = true;
                    effects
                        .actions
                        .push(Action::Reply(SendReply::Keystone(cbor)));
                }
                Ok(_) => {}
                Err(e) => ks.error = Some(format!("camera: {e}; paste the frames instead")),
            }
        }
        effects
    }

    pub fn on_update(self, u: SendUpdate, now: Instant) -> (Self, SendEffects) {
        let mut effects = SendEffects::default();
        let next = match (self, u) {
            (Stage::Proposing { form, spec }, SendUpdate::DryRun(Ok(proposal))) => Stage::Confirm {
                form,
                spec,
                proposal,
            },
            (Stage::Proposing { mut form, .. }, SendUpdate::DryRun(Err(e))) => {
                form.error = Some(e);
                Stage::Form(form)
            }
            (Stage::Running(mut r), u) => {
                on_running(&mut r, u, now, &mut effects).unwrap_or(Stage::Running(r))
            }
            (other, _) => other,
        };
        (next, effects)
    }
}

fn on_signing_key(r: &mut Running, k: KeyEvent, send_id: u64, effects: &mut SendEffects) {
    match &mut r.signing {
        Some(Signing::Passphrase {
            input, busy, error, ..
        }) if !*busy => match k.code {
            KeyCode::Esc => {
                *busy = true;
                effects.actions.push(Action::Reply(SendReply::Cancel));
            }
            KeyCode::Enter if !input.is_empty() => {
                *busy = true;
                *error = None;
                let secret = std::mem::take(input);
                effects
                    .actions
                    .push(Action::Reply(SendReply::Passphrase(secret)));
            }
            KeyCode::Backspace => input.pop(),
            KeyCode::Char(c) => input.push(c),
            _ => {}
        },
        Some(Signing::Keystone(ks)) if !ks.busy => match k.code {
            KeyCode::Esc => {
                ks.busy = true;
                effects.actions.push(Action::StopScan);
                effects.actions.push(Action::Reply(SendReply::Cancel));
            }
            KeyCode::F(2) if !ks.scanning => {
                ks.scanning = true;
                ks.error = None;
                effects.actions.push(Action::ScanCamera {
                    id: send_id,
                    answer: ks.answer,
                    request: ks.payload.clone(),
                });
            }
            KeyCode::Enter => {
                let line = std::mem::take(&mut ks.line);
                if let Some(cbor) = ks.feed(&line) {
                    ks.busy = true;
                    effects.actions.push(Action::StopScan);
                    effects
                        .actions
                        .push(Action::Reply(SendReply::Keystone(cbor)));
                }
            }
            KeyCode::Backspace => {
                ks.line.pop();
            }
            KeyCode::Char(c) => {
                push_char(&mut ks.line, c, MAX_UR_LINE_CHARS);
            }
            _ => {}
        },
        _ => {}
    }
}

fn on_running(
    r: &mut Running,
    u: SendUpdate,
    now: Instant,
    effects: &mut SendEffects,
) -> Option<Stage> {
    match u {
        SendUpdate::Proving { pool, done, total } => {
            r.progress.push(if done == 0 {
                format!("proving {total} {} action(s)…", pool_name(pool))
            } else {
                "proven".to_string()
            });
        }
        SendUpdate::NeedPassphrase { key_id } => {
            r.progress.push("waiting for the passphrase".into());
            r.signing = Some(Signing::Passphrase {
                key_id,
                input: Secret::default(),
                busy: false,
                error: None,
            });
        }
        SendUpdate::PassphraseRefused(e) => {
            if let Some(Signing::Passphrase { busy, error, .. }) = &mut r.signing {
                *busy = false;
                *error = Some(e);
            }
        }
        SendUpdate::NeedKeystone(req) => match KeystoneSign::new(&req, now) {
            Ok(ks) => {
                r.progress.push("waiting for the Keystone".into());
                r.signing = Some(Signing::Keystone(Box::new(ks)));
            }
            Err(e) => r.progress.push(format!("cannot show the request: {e}")),
        },
        SendUpdate::KeystoneRefused(e) => {
            if let Some(Signing::Keystone(ks)) = &mut r.signing {
                ks.busy = false;
                ks.collector.reset();
                ks.error = Some(format!(
                    "the daemon refused the answer: {e}; redo it on the device and scan again"
                ));
            }
        }
        SendUpdate::Signed(step) => {
            r.signing = None;
            r.progress.push(format!("step {step} signed"));
        }
        SendUpdate::Broadcast { step, txid } => {
            r.progress.push(format!("step {step} broadcast: {txid}"));
            r.txids.push(txid);
        }
        SendUpdate::TexQueued { step1, step2 } => {
            r.progress.push(format!(
                "tex pending (step 2 of 2): {step1} then {step2}; the queue finishes it"
            ));
        }
        SendUpdate::Ended(result) => {
            let verb = r.spec.flow.verb();
            let txids = std::mem::take(&mut r.txids);
            match &result {
                Ok(()) if !txids.is_empty() => {
                    effects.toast = Some((
                        Level::Good,
                        format!("{verb}: broadcast {}", short_list(&txids)),
                    ));
                    effects.actions.push(Action::Refresh);
                }
                Ok(()) => {}
                Err(e) => {
                    effects.toast = Some((Level::Bad, format!("{verb} failed: {e}")));
                }
            }
            return Some(Stage::Done {
                verb,
                txids,
                error: result.err(),
            });
        }
        SendUpdate::DryRun(_) => {}
    }
    None
}

fn short_list(txids: &[String]) -> String {
    txids
        .iter()
        .map(|t| format!("{}…", &t[..t.len().min(12)]))
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
#[path = "send_tests.rs"]
mod tests;
