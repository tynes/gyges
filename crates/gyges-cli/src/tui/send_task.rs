//! The send's own connection: the dry run, then the real `SendTransaction`
//! / `ShieldFunds` stream and the answers to its `SignatureRequired`.
//!
//! Shares all protocol, retry, abort, and camera-scan logic with the CLI via
//! [`crate::send_flow`] and [`crate::keystone`].

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use gyges_proto::v1::gyges_client::GygesClient;
use gyges_proto::v1::{SignatureKind, SignatureRequired, send_event};
use tokio::sync::mpsc;
use tonic::transport::Channel;

use crate::client::Ctx;
use crate::exit::CliError;
use crate::keystone::{ScanError, scan_with_progress};
use crate::send_flow::{
    KEYSTONE_ATTEMPTS, KeystoneAttempt, PASSPHRASE_ATTEMPTS, UnlockAttempt, abort_session,
    extract_proposal, left_open_hint, open_stream, try_complete_keystone, try_unlock_session,
};

use super::app::Event;
use super::send::{SendReply, SendSpec, SendUpdate};

type Tx = mpsc::UnboundedSender<Event>;

fn msg(s: tonic::Status) -> String {
    CliError::from_status(s).message()
}

fn update(tx: &Tx, id: u64, u: SendUpdate) {
    let _ = tx.send(Event::Send { id, update: u });
}

/// The dry run, on a connection that closes with it.
pub fn dry_run(ctx: &Ctx, tx: &Tx, id: u64, spec: SendSpec) {
    let ctx = ctx.clone();
    let tx = tx.clone();
    tokio::spawn(async move {
        let result = async {
            let mut conn = ctx.connect().await.map_err(|e| e.message())?;
            let mut stream = open_stream(&mut conn.client, spec.to_request(true))
                .await
                .map_err(|e| e.message())?;
            extract_proposal(&mut stream).await.map_err(|e| e.message())
        }
        .await;
        update(&tx, id, SendUpdate::DryRun(result));
    });
}

/// The real request. The returned sender carries the user's answers.
pub fn execute(ctx: &Ctx, tx: &Tx, id: u64, spec: SendSpec) -> mpsc::UnboundedSender<SendReply> {
    let (reply_tx, mut replies) = mpsc::unbounded_channel();
    let ctx = ctx.clone();
    let tx = tx.clone();
    tokio::spawn(async move {
        let result = run(&ctx, &tx, id, &spec, &mut replies).await;
        update(&tx, id, SendUpdate::Ended(result));
    });
    reply_tx
}

async fn run(
    ctx: &Ctx,
    tx: &Tx,
    id: u64,
    spec: &SendSpec,
    replies: &mut mpsc::UnboundedReceiver<SendReply>,
) -> Result<(), String> {
    let mut conn = ctx.connect().await.map_err(|e| e.message())?;
    // Same channel, same connection: what the paused stream needs.
    let mut side = conn.client.clone();
    let mut stream = open_stream(&mut conn.client, spec.to_request(false))
        .await
        .map_err(|e| e.message())?;
    while let Some(ev) = stream.message().await.map_err(msg)? {
        match ev.event {
            Some(send_event::Event::Proposed(_)) | None => {}
            Some(send_event::Event::Proving(p)) => update(
                tx,
                id,
                SendUpdate::Proving {
                    pool: p.pool(),
                    done: p.actions_done,
                    total: p.actions_total,
                },
            ),
            Some(send_event::Event::SignatureRequired(req)) => match req.kind() {
                SignatureKind::KeystoneBatch | SignatureKind::KeystoneSinglePczt => {
                    keystone(&mut side, tx, id, req, replies).await?
                }
                _ => passphrase(&mut side, tx, id, &req, replies).await?,
            },
            Some(send_event::Event::Signed(s)) => update(tx, id, SendUpdate::Signed(s.step)),
            Some(send_event::Event::Broadcast(b)) => update(
                tx,
                id,
                SendUpdate::Broadcast {
                    step: b.step,
                    txid: b.txid,
                },
            ),
            Some(send_event::Event::TexQueued(t)) => update(
                tx,
                id,
                SendUpdate::TexQueued {
                    step1: t.step1_txid,
                    step2: t.step2_txid,
                },
            ),
            Some(send_event::Event::Mined(_)) => {}
        }
    }
    Ok(())
}

async fn passphrase(
    c: &mut GygesClient<Channel>,
    tx: &Tx,
    id: u64,
    req: &SignatureRequired,
    replies: &mut mpsc::UnboundedReceiver<SendReply>,
) -> Result<(), String> {
    update(
        tx,
        id,
        SendUpdate::NeedPassphrase {
            key_id: req.key_id.clone(),
        },
    );
    let mut attempt = 0;
    loop {
        match replies.recv().await {
            Some(SendReply::Passphrase(secret)) => {
                attempt += 1;
                match try_unlock_session(
                    c,
                    &req.key_id,
                    &req.session_id,
                    secret.into_zeroizing(),
                    attempt,
                    PASSPHRASE_ATTEMPTS,
                )
                .await
                {
                    UnlockAttempt::Unlocked => return Ok(()),
                    UnlockAttempt::RateLimited(err) => {
                        attempt -= 1;
                        update(tx, id, SendUpdate::PassphraseRefused(err.message()));
                    }
                    UnlockAttempt::WrongPassphrase {
                        attempt,
                        max_attempts,
                    } => {
                        update(
                            tx,
                            id,
                            SendUpdate::PassphraseRefused(format!(
                                "wrong passphrase ({attempt} of {max_attempts})"
                            )),
                        );
                    }
                    UnlockAttempt::Failed(err) => return Err(err.message()),
                }
            }
            Some(SendReply::Keystone(_)) => {}
            Some(SendReply::Cancel) | None => {
                abort_session(c, &req.session_id).await;
                return Err("cancelled: nothing was signed".into());
            }
        }
    }
}

async fn keystone(
    c: &mut GygesClient<Channel>,
    tx: &Tx,
    id: u64,
    req: SignatureRequired,
    replies: &mut mpsc::UnboundedReceiver<SendReply>,
) -> Result<(), String> {
    let session_id = req.session_id.clone();
    let left_open = || {
        format!(
            "the Keystone session is left open: {}",
            left_open_hint(&session_id)
        )
    };
    update(tx, id, SendUpdate::NeedKeystone(Box::new(req)));
    let mut attempt = 0;
    loop {
        match replies.recv().await {
            Some(SendReply::Keystone(payload)) => {
                attempt += 1;
                match try_complete_keystone(c, &session_id, payload, attempt, KEYSTONE_ATTEMPTS)
                    .await
                {
                    KeystoneAttempt::Completed => return Ok(()),
                    KeystoneAttempt::Refused { detail, .. } => {
                        update(tx, id, SendUpdate::KeystoneRefused(detail));
                    }
                    KeystoneAttempt::Failed(err) => {
                        return Err(format!("{}; {}", err.message(), left_open()));
                    }
                }
            }
            Some(SendReply::Passphrase(_)) => {}
            Some(SendReply::Cancel) | None => return Err(left_open()),
        }
    }
}

/// Read the device's answer with the first camera until `stop` is set.
/// Progress and the answer come back as events tagged with `id`.
pub fn scan(tx: &Tx, id: u64, answer: &'static str, request: Vec<u8>, stop: Arc<AtomicBool>) {
    let tx = tx.clone();
    tokio::task::spawn_blocking(move || {
        let progress_tx = tx.clone();
        let outcome = scan_with_progress(
            None,
            answer,
            request,
            Duration::from_secs(120),
            &stop,
            |_| {},
            |fragments| {
                let _ = progress_tx.send(Event::ScanProgress { id, fragments });
            },
        );
        if !stop.load(Ordering::Relaxed) {
            let result = match outcome {
                Ok(cbor) => Ok(cbor),
                Err(ScanError::Stopped) => return,
                Err(ScanError::Other(e)) => Err(e),
            };
            let _ = tx.send(Event::Scanned { id, result });
        }
    });
}
