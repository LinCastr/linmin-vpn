//! Chat messages, as the service sends them. They outlive one connection to the
//! service, which is renewed every few seconds.

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use crate::proto::{Attr, Value};

mod tag {
    pub const EVENT: u16 = 0x0301;
    pub const NODE_ID: u16 = 0x01e1;
    pub const ALIAS: u16 = 0x0304;
    pub const CHAT_ID: u16 = 0x0381;
    pub const KIND: u16 = 0x0382; // 0 for text; the others are notices
    pub const MESSAGE_ID: u16 = 0x0383;
    pub const TEXT: u16 = 0x0386;
    pub const FLAGS: u16 = 0x0387;
    pub const TIME: u16 = 0x0389;
    pub const AUTHOR: u16 = 0x1317;
    pub const MESSAGE: u16 = 0x1346;
    pub const PRIVATE_CHAT: u16 = 0x1347;
    pub const REPLY: u16 = 0x1351;
}

/// The event that brings messages nobody asked for.
const NEWS: u32 = 30;
const DELETED: u32 = 1;
/// Messages kept per chat.
const KEPT: usize = 200;
/// A chat asked for this recently is on somebody's screen.
const ON_SCREEN: Duration = Duration::from_secs(3);

#[derive(Debug, Clone, PartialEq)]
pub struct Message {
    pub author: u64,
    pub time: i64,
    pub text: String,
}

#[derive(Default)]
struct Room {
    /// By id, which is also the order they were sent in.
    messages: BTreeMap<u64, Message>,
    unread: u32,
    read: Option<Instant>,
    /// The history was fetched on this connection.
    complete: bool,
}

#[derive(Default)]
pub struct Chats {
    rooms: HashMap<u64, Room>,
    /// Chats with one other person, by their node id.
    private: HashMap<u64, u64>,
    names: HashMap<u64, String>,
}

impl Chats {
    /// Takes in what a frame from the service says about chats.
    pub fn apply(&mut self, frame: &[Attr], own_id: u64) {
        let news = frame.iter().any(|a| a.tag == tag::EVENT && a.value == Value::U32(NEWS));
        self.walk(frame, own_id, news);
    }

    fn walk(&mut self, attrs: &[Attr], own_id: u64, news: bool) {
        for a in attrs {
            let Value::Container(fields) = &a.value else { continue };
            match a.tag {
                tag::MESSAGE => self.message(fields, own_id, news),
                tag::PRIVATE_CHAT => {
                    if let (Some(node), Some(chat)) = (u64_of(fields, tag::NODE_ID), u64_of(fields, tag::CHAT_ID)) {
                        self.private.insert(node, chat);
                    }
                }
                tag::AUTHOR => {
                    if let (Some(node), Some(Value::Str(name))) = (u64_of(fields, tag::NODE_ID), find(fields, tag::ALIAS)) {
                        self.names.insert(node, name.clone());
                    }
                }
                _ => self.walk(fields, own_id, news),
            }
        }
    }

    fn message(&mut self, fields: &[Attr], own_id: u64, news: bool) {
        let (Some(chat), Some(id)) = (u64_of(fields, tag::CHAT_ID), u64_of(fields, tag::MESSAGE_ID)) else { return };
        let room = self.rooms.entry(chat).or_default();
        if u32_of(fields, tag::FLAGS) & DELETED != 0 {
            room.messages.remove(&id);
            return;
        }
        let Some(Value::Text(text)) = find(fields, tag::TEXT) else { return };
        if u32_of(fields, tag::KIND) != 0 {
            return;
        }
        let author = u64_of(fields, tag::NODE_ID).unwrap_or_default();
        let time = match find(fields, tag::TIME) {
            Some(Value::Time(t)) => unix_time(*t),
            _ => 0,
        };
        // An edited message comes again under its id.
        let new = room.messages.insert(id, Message { author, time, text: text.clone() }).is_none();
        if new && news && author != own_id && room.read.is_none_or(|t| t.elapsed() > ON_SCREEN) {
            room.unread += 1;
        }
        while room.messages.len() > KEPT {
            room.messages.pop_first();
        }
    }

    /// What was missed between two connections is not known, so ask again.
    pub fn reconnected(&mut self) {
        self.rooms.values_mut().for_each(|r| r.complete = false);
    }

    pub fn is_complete(&self, chat: u64) -> bool {
        self.rooms.get(&chat).is_some_and(|r| r.complete)
    }

    pub fn set_complete(&mut self, chat: u64, complete: bool) {
        self.rooms.entry(chat).or_default().complete = complete;
    }

    pub fn read(&mut self, chat: u64) -> Vec<(u64, Message)> {
        let room = self.rooms.entry(chat).or_default();
        room.unread = 0;
        room.read = Some(Instant::now());
        room.messages.iter().map(|(id, m)| (*id, m.clone())).collect()
    }

    pub fn unread(&self, chat: u64) -> u32 {
        self.rooms.get(&chat).map_or(0, |r| r.unread)
    }

    pub fn private(&self, node: u64) -> Option<u64> {
        self.private.get(&node).copied()
    }

    pub fn set_private(&mut self, node: u64, chat: u64) {
        self.private.insert(node, chat);
    }

    /// The name of an author who is in none of our networks.
    pub fn name(&self, node: u64) -> Option<&str> {
        self.names.get(&node).map(String::as_str)
    }
}

/// The chat a reply is about.
pub fn chat_of(reply: &[Attr]) -> Option<u64> {
    match find(reply, tag::REPLY) {
        Some(Value::Container(fields)) => u64_of(fields, tag::CHAT_ID).filter(|id| *id != 0),
        _ => None,
    }
}

fn unix_time(filetime: u64) -> i64 {
    /// Seconds from 1601 to 1970.
    const EPOCH: i64 = 11_644_473_600;
    ((filetime / 10_000_000) as i64 - EPOCH).max(0)
}

fn find(attrs: &[Attr], tag: u16) -> Option<&Value> {
    attrs.iter().find(|a| a.tag == tag).map(|a| &a.value)
}

fn u64_of(attrs: &[Attr], tag: u16) -> Option<u64> {
    match find(attrs, tag) {
        Some(Value::U64(v)) => Some(*v),
        _ => None,
    }
}

fn u32_of(attrs: &[Attr], tag: u16) -> u32 {
    match find(attrs, tag) {
        Some(Value::U32(v)) => *v,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(tag: u16, v: u64) -> Attr {
        Attr::new(tag, Value::U64(v))
    }

    fn message(n: u64, author: u64, text: &str, flags: u32) -> Attr {
        let mut fields = vec![id(tag::CHAT_ID, 5), Attr::u32(tag::KIND, 0), id(tag::MESSAGE_ID, n), id(tag::NODE_ID, author)];
        fields.push(Attr::u32(tag::FLAGS, flags));
        if flags & DELETED == 0 {
            fields.push(Attr::new(tag::TEXT, Value::Text(text.into())));
        }
        // 2026-12-23 00:00:00 UTC
        fields.push(Attr::new(tag::TIME, Value::Time((1_798_070_400 + 11_644_473_600) * 10_000_000)));
        Attr::container(tag::MESSAGE, fields)
    }

    fn news(m: Vec<Attr>) -> Vec<Attr> {
        vec![Attr::u32(tag::EVENT, NEWS), Attr::container(0x134c, m)]
    }

    #[test]
    fn history_and_news_make_one_conversation() {
        let mut chats = Chats::default();
        let author = Attr::container(tag::AUTHOR, vec![id(tag::NODE_ID, 9), Attr::str(tag::ALIAS, "GONE")]);
        let reply = vec![Attr::container(tag::REPLY, vec![id(tag::CHAT_ID, 5), message(2, 9, "b", 0), message(1, 1, "a", 0), author])];
        assert_eq!(chat_of(&reply), Some(5));
        chats.apply(&reply, 1);
        assert_eq!((chats.unread(5), chats.name(9)), (0, Some("GONE")));
        chats.apply(&news(vec![message(3, 9, "c", 0), message(4, 1, "mine", 0)]), 1);
        assert_eq!(chats.unread(5), 1);
        let all = chats.read(5);
        assert_eq!(all.iter().map(|(_, m)| m.text.as_str()).collect::<Vec<_>>(), ["a", "b", "c", "mine"]);
        assert_eq!(all[0].1.time, 1_798_070_400);
        // On screen now: nothing piles up. One edited, one deleted.
        chats.apply(&news(vec![message(5, 9, "d", 0), message(2, 9, "B", 2), message(1, 1, "", DELETED)]), 1);
        assert_eq!(chats.unread(5), 0);
        assert_eq!(chats.read(5).iter().map(|(_, m)| m.text.as_str()).collect::<Vec<_>>(), ["B", "c", "mine", "d"]);
    }

    #[test]
    fn private_chats_are_found_by_person() {
        let mut chats = Chats::default();
        let one = Attr::container(tag::PRIVATE_CHAT, vec![id(tag::NODE_ID, 9), id(tag::CHAT_ID, 77)]);
        chats.apply(&[Attr::container(0x1320, vec![Attr::container(0x1321, vec![one])])], 1);
        assert_eq!((chats.private(9), chats.private(8)), (Some(77), None));
    }
}
