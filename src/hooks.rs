// Hooks: an external command run when an event worth telling a person happens.
//
// The hook rides on the event stream (`events.rs`): every event a command emits passes through
// `fire`, whether or not `BKT_EVENTS` is set, so a notification never needs a trigger point of its
// own. Two kinds of event can run the hook:
//
//   a notice      (`Event::Notice`), named by its kind: `secure-ready`, `secure-stalled`,
//                 `cves-updated`, `cves-relevant`;
//   a finish      (`Event::Finished`), named `finished:<command>:<outcome>`, for example
//                 `finished:integrate:halted`.
//
// `BKT_HOOK_ON` selects names, comma-separated. An entry selects a name equal to it or one that
// starts with the entry followed by `:`, so `finished` selects every finish, `finished:integrate`
// every integrate, `finished:integrate:ok` only a building one; `all` selects everything. Unset,
// the worker's notices are selected (`config::default::HOOK_ON`).
//
// `BKT_HOOK` runs through `sh -c` with the one-line message as `$1`, so a notifier that takes the
// message as its argument works as given (`BKT_HOOK=notify-send`). The variables in
// `config::HOOK_EXPORTS` carry the event name, the message and the whole event as JSON for a
// script that wants more. The hook runs detached in its own process group (an interrupt aimed at
// toboggan does not reach it), is never waited on by the command, and does not inherit
// `BKT_EVENTS` or `BKT_HOOK`, so a hook that runs toboggan itself neither writes into the
// caller's event stream nor triggers itself.

use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};

use crate::config::{self, key};
use crate::events::Event;

/// The hook name of `event`, `None` for an event that never runs the hook.
pub fn name(event: &Event, command: Option<&str>) -> Option<String> {
    match event {
        Event::Notice { kind, .. } => Some(kind.clone()),
        Event::Finished { outcome, .. } => {
            let outcome = serde_json::to_value(outcome).ok()?;
            Some(format!(
                "finished:{}:{}",
                command.unwrap_or("toboggan"),
                outcome.as_str()?
            ))
        }
        _ => None,
    }
}

/// Whether `on` (a `BKT_HOOK_ON` value) selects `name`.
pub fn selected(on: &str, name: &str) -> bool {
    on.split(',').map(str::trim).any(|e| {
        e == "all"
            || e == name
            || (!e.is_empty()
                && name
                    .strip_prefix(e)
                    .is_some_and(|rest| rest.starts_with(':')))
    })
}

/// The one-line message for a person.
pub fn message(event: &Event, command: Option<&str>) -> String {
    match event {
        Event::Notice { message, .. } => message.clone(),
        Event::Finished { summary, .. } => {
            let first = summary.lines().next().unwrap_or("");
            match command {
                Some(c) if !first.starts_with(c) => format!("toboggan {c}: {first}"),
                _ => format!("toboggan {first}"),
            }
        }
        _ => String::new(),
    }
}

/// Run the hook for `event` if one is configured and selects it. `command` is the running
/// toboggan command (`started.command`).
pub fn fire(event: &Event, command: Option<&str>) {
    let Some(hook) = config::get(key::HOOK) else {
        return;
    };
    let Some(name) = name(event, command) else {
        return;
    };
    let on = config::get(key::HOOK_ON).unwrap_or_else(|| config::default::HOOK_ON.to_string());
    if !selected(&on, &name) {
        return;
    }
    let message = message(event, command);
    let json = serde_json::to_string(event).unwrap_or_default();
    let spawned = Command::new("sh")
        .arg("-c")
        .arg(format!("{hook} \"$@\""))
        .arg("toboggan")
        .arg(&message)
        .env(key::HOOK_EVENT, &name)
        .env(key::HOOK_MESSAGE, &message)
        .env(key::HOOK_JSON, &json)
        .env_remove(key::EVENTS)
        .env_remove(key::HOOK)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn();
    match spawned {
        // Reaped on a thread so a long hook neither blocks the command nor lingers as a zombie;
        // a failing hook is reported once, in the command's own output.
        Ok(child) => {
            let _ = std::thread::Builder::new()
                .name("hook".into())
                .spawn(move || {
                    if let Ok(out) = child.wait_with_output() {
                        if !out.status.success() {
                            let err = String::from_utf8_lossy(&out.stderr);
                            println!(
                                "[hook] {name}: hook exited {}{}",
                                out.status
                                    .code()
                                    .map_or("on a signal".into(), |c| c.to_string()),
                                err.lines()
                                    .last()
                                    .map_or(String::new(), |l| format!(": {l}"))
                            );
                        }
                    }
                });
        }
        Err(e) => println!("[hook] {name}: could not start sh: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::Outcome;

    fn finished(outcome: Outcome) -> Event {
        Event::Finished {
            outcome,
            reason: None,
            summary: "OK, 8 of 10 build".into(),
            branch: None,
            head: None,
            report: None,
        }
    }

    #[test]
    fn names() {
        let n = Event::Notice {
            kind: "secure-ready".into(),
            message: "m".into(),
            count: None,
            cves: Vec::new(),
        };
        assert_eq!(name(&n, Some("secure")).as_deref(), Some("secure-ready"));
        assert_eq!(
            name(&finished(Outcome::Halted), Some("integrate")).as_deref(),
            Some("finished:integrate:halted")
        );
        assert_eq!(name(&Event::Phase { phase: "x".into() }, None), None);
    }

    #[test]
    fn selection() {
        let d = config::default::HOOK_ON;
        assert!(selected(d, "secure-ready"));
        assert!(selected(d, "cves-updated"));
        assert!(!selected(d, "finished:integrate:ok"));
        assert!(selected("finished", "finished:integrate:ok"));
        assert!(selected("finished:integrate", "finished:integrate:halted"));
        assert!(selected(" finished:integrate:ok ", "finished:integrate:ok"));
        assert!(!selected(
            "finished:integrate:ok",
            "finished:integrate:halted"
        ));
        // A prefix only matches at a `:` boundary.
        assert!(!selected("finished:int", "finished:integrate:ok"));
        assert!(!selected("secure", "secure-ready"));
        assert!(!selected("", "secure-ready"));
        assert!(selected("x,all", "anything"));
    }

    #[test]
    fn messages() {
        assert_eq!(
            message(&finished(Outcome::Ok), Some("integrate")),
            "toboggan integrate: OK, 8 of 10 build"
        );
    }
}
