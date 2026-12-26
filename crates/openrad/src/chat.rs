//! Linmin: chat, which openrad does not have. Requests and events travel on the
//! server session as operation 48.

use std::sync::Mutex;

use anyhow::Result;

use crate::protocol::{CLIENT_OP, field, int32, int64, records, tlv, u32v, u64v};

/// Requests and events. Answers to requests come as 47.
pub const OPERATION: u32 = 48;
/// What a request asks for.
pub const START: u32 = 0;
pub const POST: u32 = 2;
pub const HISTORY: u32 = 9;
/// Kept until the front end takes it; more than this is dropped, oldest first.
const INBOX: usize = 2000;

static RECEIVED: Mutex<Vec<Event>> = Mutex::new(Vec::new());
static OPENED: Mutex<Vec<(u64, u64)>> = Mutex::new(Vec::new());

/// One message of a chat, as it arrived.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Event {
    pub chat: u64,
    pub id: u64,
    /// Zero when the server did not say.
    pub author: u64,
    pub text: String,
    /// From the answer to a request, not something just said.
    pub history: bool,
}

fn request(sequence: u64, context: u32, args: Vec<u8>) -> Vec<u8> {
    [
        u32v(CLIENT_OP, OPERATION),
        tlv(0x1348, &[u64v(0x02000340, sequence), u32v(0x0100034a, context), tlv(0x1352, &args)].concat()),
    ]
    .concat()
}

/// Posts `text` to a chat. `local` tells this machine's messages apart.
pub fn post(sequence: u64, chat: u64, local: u32, text: &str) -> Vec<u8> {
    let mut utf8 = text.as_bytes().to_vec();
    utf8.push(0);
    let args = [u32v(0x01000380, POST), u64v(0x02000381, chat), u32v(0x01000384, local), tlv(0x0e000386, &utf8)].concat();
    request(sequence, local, args)
}

/// Opens the chat with one person; the answer to `sequence` names it.
pub fn start(sequence: u64, member: u64) -> Vec<u8> {
    request(sequence, sequence as u32, [u32v(0x01000380, START), u64v(0x020001e1, member)].concat())
}

/// Asks for what was said, from the newest back.
pub fn history(sequence: u64, chat: u64) -> Vec<u8> {
    let args = [u32v(0x01000380, HISTORY), u64v(0x02000381, chat), u32v(0x01000397, 0)].concat();
    request(sequence, sequence as u32, args)
}

/// Every message in a server record, at any depth. Unreadable parts are skipped.
pub fn messages(data: &[u8]) -> Vec<Event> {
    fn walk(data: &[u8], depth: u8, out: &mut Vec<Event>) {
        let Ok(fields) = records(data) else { return };
        let read = || -> Result<Event> {
            let text = field(&fields, 0x0e000386)?;
            Ok(Event {
                chat: int64(field(&fields, 0x02000381)?)?,
                id: int64(field(&fields, 0x02000383)?)?,
                author: field(&fields, 0x020001e1).and_then(int64).unwrap_or(0),
                text: String::from_utf8_lossy(text.strip_suffix(&[0]).unwrap_or(text)).into_owned(),
                history: false,
            })
        };
        if let Ok(event) = read() {
            out.push(event);
        }
        // Containers have a zero type byte and a 0x13xx number.
        for record in &fields {
            if depth < 6 && record.tag >> 8 == 0x13 {
                walk(record.value, depth + 1, out);
            }
        }
    }
    let mut out = Vec::new();
    walk(data, 0, &mut out);
    out
}

/// (request number, chat) from the answer to a [`start`].
pub fn opened(data: &[u8]) -> Option<(u64, u64)> {
    let reply = records(data).ok()?;
    let body = records(field(&reply, 0x1349).ok()?).ok()?;
    let inner = records(field(&body, 0x1351).ok()?).ok()?;
    if int32(field(&inner, 0x01000380).ok()?).ok()? != START {
        return None;
    }
    let request = int64(field(&body, 0x02000340).ok()?).ok()?;
    let chat = int64(field(&inner, 0x02000381).ok()?).ok()?;
    Some((request, chat))
}

pub fn take_opened() -> Vec<(u64, u64)> {
    std::mem::take(&mut *OPENED.lock().unwrap_or_else(|e| e.into_inner()))
}

pub(crate) fn receive(data: &[u8]) {
    if let Some(chat) = opened(data) {
        OPENED.lock().unwrap_or_else(|e| e.into_inner()).push(chat);
    }
    // A refusal carries its code; say so in the log rather than lose it.
    if let Some(code) = refusal(data).filter(|code| *code != 0) {
        eprintln!("openrad: chat request refused (server error {code})");
    }
    let mut inbox = RECEIVED.lock().unwrap_or_else(|e| e.into_inner());
    let answer = records(data).is_ok_and(|r| field(&r, 0x1349).is_ok());
    inbox.extend(messages(data).into_iter().map(|m| Event { history: answer, ..m }));
    let extra = inbox.len().saturating_sub(INBOX);
    inbox.drain(..extra);
}

fn refusal(data: &[u8]) -> Option<u32> {
    let reply = records(data).ok()?;
    let body = records(field(&reply, 0x1349).ok()?).ok()?;
    int32(field(&body, 0x010001d2).ok()?).ok()
}

/// What arrived since the last call. Only for a service in this process.
pub fn take() -> Vec<Event> {
    std::mem::take(&mut *RECEIVED.lock().unwrap_or_else(|e| e.into_inner()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_message_as_the_server_sends_it() {
        let message = [
            u64v(0x02000381, 7),
            u64v(0x02000383, 9),
            u64v(0x020001e1, 42),
            tlv(0x0e000386, b"teste123\0"),
        ]
        .concat();
        let record = [u32v(0x01000320, OPERATION), tlv(0x134c, &tlv(0x1346, &message))].concat();
        assert_eq!(messages(&record), [Event { chat: 7, id: 9, author: 42, text: "teste123".into(), history: false }]);
        assert!(messages(&[1, 2, 3]).is_empty());
    }
}
