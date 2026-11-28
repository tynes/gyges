//! Rendering the TUI send/shield modal (`tui::send::Stage`). Pure ratatui.

use gyges_proto::v1::Proposal;
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Clear, Paragraph, Wrap};

use crate::amount::{ParsedAmount, format_zec, parse_amount};
use crate::display::{keystone_protocol_name, pool_name};
use crate::tx::render_proposal;

use super::addresses::{qr_size, qr_widget};
use super::send::{FROM_POOLS, Field, Form, KeystoneSign, OUT_POOLS, Signing, Stage};
use super::ui::{bad, dim, key_style, ok, warn};

fn field_line<'a>(
    label: &'a str,
    value: String,
    focused: bool,
    hint: Option<Span<'a>>,
) -> Line<'a> {
    let mut spans = vec![
        Span::styled(
            format!("{label:>10}  "),
            if focused { key_style() } else { dim() },
        ),
        Span::styled(
            value,
            if focused {
                Style::new().add_modifier(Modifier::UNDERLINED)
            } else {
                Style::new()
            },
        ),
    ];
    if focused {
        spans.push(Span::styled("▏", key_style()));
    }
    if let Some(h) = hint {
        spans.push(Span::raw("  "));
        spans.push(h);
    }
    Line::from(spans)
}

fn inspect_hint(f: &Form) -> Option<Span<'static>> {
    match f.inspected()? {
        Ok(i) if !i.valid => Some(Span::styled(format!("invalid: {}", i.error), bad())),
        Ok(i) if i.transparent_source_only => Some(Span::styled(
            "tex: paid from transparent funds in two steps",
            warn(),
        )),
        Ok(i) => {
            let receivers: Vec<&str> = i.receivers.iter().map(|r| pool_name(r.pool())).collect();
            Some(Span::styled(format!("✓ {}", receivers.join(", ")), ok()))
        }
        Err(e) => Some(Span::styled(e.clone(), dim())),
    }
}

fn form_lines(f: &Form) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    for field in f.fields() {
        let focused = f.focus == *field;
        let line = match field {
            Field::To => field_line("to", f.to.clone(), focused, inspect_hint(f)),
            Field::Amount => {
                let hint = match parse_amount(&f.amount) {
                    _ if f.amount.is_empty() => Span::styled("1.25, 125000000z or max", dim()),
                    Ok(ParsedAmount::Max) => {
                        Span::styled("everything spendable, less the fee", dim())
                    }
                    Ok(ParsedAmount::Zatoshis(z)) => {
                        Span::styled(format!("{} ZEC", format_zec(z as i64)), ok())
                    }
                    Err(e) => Span::styled(e, bad()),
                };
                field_line("amount", f.amount.clone(), focused, Some(hint))
            }
            Field::Memo => field_line(
                "memo",
                f.memo.clone(),
                focused,
                Some(Span::styled("optional; shielded recipients only", dim())),
            ),
            Field::Pool => field_line(
                "pay into",
                format!("‹ {} ›", OUT_POOLS[f.out_pool].1),
                focused,
                None,
            ),
            Field::From => field_line(
                "spend",
                format!("‹ {} ›", FROM_POOLS[f.from].1),
                focused,
                None,
            ),
            Field::ViaTor => field_line(
                "via Tor",
                if f.via_tor {
                    "[x] broadcast through the fallback over Tor"
                } else {
                    "[ ] broadcast through the node"
                }
                .to_string(),
                focused,
                None,
            ),
            Field::Threshold => field_line(
                "threshold",
                f.threshold.clone(),
                focused,
                Some(Span::styled(
                    "only when transparent funds reach this; empty is any",
                    dim(),
                )),
            ),
        };
        lines.push(line);
    }
    lines.push(Line::default());
    if let Some(e) = &f.error {
        lines.push(Line::styled(e.clone(), bad()));
    }
    lines.push(Line::styled(
        "Tab/↑↓ field · ←→/Space choose · Enter review (dry run) · Esc close",
        dim(),
    ));
    lines
}

fn draw_keystone(f: &mut Frame, area: Rect, ks: &KeystoneSign) {
    let (w, h) = qr_size(&ks.qr);
    let [qr_area, text_area] = Layout::vertical([
        Constraint::Length(h.min(area.height.saturating_sub(5))),
        Constraint::Min(5),
    ])
    .areas(area);
    if w <= qr_area.width && h <= qr_area.height {
        let x = qr_area.x + (qr_area.width - w) / 2;
        f.render_widget(
            qr_widget(&ks.qr),
            Rect {
                x,
                width: w,
                ..qr_area
            },
        );
    }
    let (resolved, total) = ks.collector.progress();
    let protocol = keystone_protocol_name(ks.kind);
    let mut lines = Vec::new();
    if w > qr_area.width || h > qr_area.height {
        lines.push(Line::styled(
            format!(
                "Enlarge the terminal to at least {}x{} to show the request, or show it from another terminal with `gyges pczt qr-export --session {}`.",
                w + 4,
                h + 12,
                ks.session_id
            ),
            warn(),
        ));
    }
    lines.push(Line::raw(format!(
        "Scan this with the Keystone ({protocol}, {} frame(s)), check the recipients and amounts, approve, then give the answer here:",
        ks.frames.fragment_count()
    )));
    lines.push(Line::from(vec![
        Span::styled("paste the answer's ur: frames", key_style()),
        Span::raw(if cfg!(feature = "camera") {
            " · F2 scan with the camera"
        } else {
            ""
        }),
        Span::raw(" · Esc leave (the session stays open)"),
    ]));
    if ks.scanning {
        let (r, t) = ks.scan_progress;
        lines.push(Line::styled(
            if t > 0 {
                format!("scanning with the camera… {r} of {t} fragments")
            } else {
                "scanning with the camera… point it at the Keystone's answer".to_string()
            },
            warn(),
        ));
    }
    if total > 0 {
        lines.push(Line::styled(
            format!("answer: {resolved} of {total} fragments"),
            ok(),
        ));
    }
    if !ks.line.is_empty() {
        lines.push(Line::raw(format!("> {}", ks.line)));
    }
    if ks.busy {
        lines.push(Line::styled("completing the signature…", dim()));
    }
    if let Some(e) = &ks.error {
        lines.push(Line::styled(e.clone(), bad()));
    }
    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), text_area);
}

fn confirm_lines(verb: &str, proposal: &Proposal) -> Vec<Line<'static>> {
    let mut lines: Vec<Line> = render_proposal(proposal)
        .lines()
        .map(|l| Line::raw(l.to_string()))
        .collect();
    lines.push(Line::default());
    lines.push(Line::from(vec![
        Span::styled(
            format!("{verb} {} ZEC in total? ", format_zec(proposal.total_debit)),
            Style::new().add_modifier(Modifier::BOLD),
        ),
        Span::styled("Enter/y yes · Esc/n back", key_style()),
    ]));
    lines
}

pub fn draw(f: &mut Frame, area: Rect, stage: &Stage) {
    f.render_widget(Clear, area);
    let title = match stage {
        Stage::Form(form) | Stage::Proposing { form, .. } | Stage::Confirm { form, .. } => {
            format!(" {} from {} ", form.flow.verb(), form.key_id)
        }
        Stage::Running(r) => format!(" {} from {} ", r.spec.flow.verb(), r.spec.key_id),
        Stage::Done { verb, .. } => format!(" {verb} "),
    };
    let block = Block::bordered().title(title).border_style(key_style());
    let inner = block.inner(area);
    f.render_widget(block, area);
    match stage {
        Stage::Form(form) => f.render_widget(
            Paragraph::new(form_lines(form)).wrap(Wrap { trim: false }),
            inner,
        ),
        Stage::Proposing { .. } => f.render_widget(
            Paragraph::new(Line::styled(
                "Proposing (dry run; nothing is signed)… Esc back",
                dim(),
            )),
            inner,
        ),
        Stage::Confirm { form, proposal, .. } => f.render_widget(
            Paragraph::new(confirm_lines(form.flow.verb(), proposal)).wrap(Wrap { trim: false }),
            inner,
        ),
        Stage::Running(r) => match &r.signing {
            Some(Signing::Keystone(ks)) => draw_keystone(f, inner, ks),
            sign => {
                let mut lines = vec![
                    Line::styled(
                        format!(
                            "{} ZEC in total, {} ZEC in fees, {} step(s)",
                            format_zec(r.proposal.total_debit),
                            format_zec(r.proposal.total_fee),
                            r.proposal.steps.len()
                        ),
                        Style::new().add_modifier(Modifier::BOLD),
                    ),
                    Line::default(),
                ];
                lines.extend(r.progress.iter().map(|p| Line::raw(p.clone())));
                if let Some(Signing::Passphrase {
                    key_id,
                    input,
                    busy,
                    error,
                }) = sign
                {
                    lines.push(Line::default());
                    lines.push(Line::from(vec![
                        Span::styled(format!("passphrase for {key_id}: "), key_style()),
                        Span::raw("•".repeat(input.len())),
                        Span::styled(if *busy { "" } else { "▏" }, key_style()),
                    ]));
                    if *busy {
                        lines.push(Line::styled("unlocking…", dim()));
                    } else {
                        lines.push(Line::styled(
                            "Enter sign · Esc cancel (nothing is signed). The key is used for this send only.",
                            dim(),
                        ));
                    }
                    if let Some(e) = error {
                        lines.push(Line::styled(e.clone(), bad()));
                    }
                }
                f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
            }
        },
        Stage::Done { txids, error, .. } => {
            let mut lines = Vec::new();
            for t in txids {
                lines.push(Line::from(vec![
                    Span::styled("txid  ", dim()),
                    Span::raw(t.clone()),
                ]));
            }
            match error {
                None => lines.push(Line::styled("Done.", ok())),
                Some(e) => lines.push(Line::styled(e.clone(), bad())),
            }
            lines.push(Line::default());
            lines.push(Line::styled("Enter/Esc close", dim()));
            f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
        }
    }
}
