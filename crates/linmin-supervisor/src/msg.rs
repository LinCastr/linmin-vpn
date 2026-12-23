//! Builds GUI -> service command frames from the mapped command set.
//!
//! A command carries the request id `034a` first, then the command code `0300`,
//! then its arguments (loose attributes or an argument container, per command).
//! A request id of `NO_REPLY` (`0xffffffff`) tells the service not to answer;
//! the GUI uses it only for the periodic visible-nodes ping. See
//! `docs/PROTOCOL.md` for the command table.
//!
//! Commands that need the `030d` password blob (CreateNetwork, JoinNetwork)
//! are implemented using the UTF-16LE one-time pad cipher.

use crate::proto::{Attr, Value};

/// Request id that suppresses the service reply.
pub const NO_REPLY: u32 = 0xffff_ffff;

// Command codes (attribute 0300). Separate number space from event types.
pub mod cmd {
    pub const CREATE_NETWORK: u32 = 2;
    pub const JOIN_NETWORK: u32 = 3;
    pub const SWITCH_POWER: u32 = 4;
    pub const LEAVE_NETWORK: u32 = 5;
    pub const KICK_NODE: u32 = 6;
    pub const ENABLE_NETWORK: u32 = 8;
    pub const APPROVE_JOIN: u32 = 10;
    pub const UPDATE_NETWORK: u32 = 14;
    pub const DELETE_NETWORK: u32 = 15;
    pub const GRANT_ADMIN: u32 = 16;
    pub const REVOKE_ADMIN: u32 = 17;
    pub const CHANGE_ALIAS: u32 = 18;
    pub const ENUM_PUBLIC_NETWORKS: u32 = 19;
    pub const UPDATE_VISIBLE_NODES: u32 = 20;
    pub const CHAT: u32 = 29;
}

/// What a [`cmd::CHAT`] asks for.
mod chat {
    pub const START: u32 = 0;
    pub const POST: u32 = 2;
    pub const HISTORY: u32 = 9;
    /// From the newest message back.
    pub const UP: u32 = 0;
}

// Attribute tags used when building commands.
mod tag {
    pub const REQ_ID: u16 = 0x034a;
    pub const CMD: u16 = 0x0300;
    pub const ALIAS: u16 = 0x0304;
    pub const NET_NAME: u16 = 0x0306;
    pub const NET_PROP_A: u16 = 0x0308;
    pub const NET_GUID: u16 = 0x0309;
    pub const PASSWORD_BLOB: u16 = 0x030d;
    pub const POWER: u16 = 0x0311;
    pub const ENABLED: u16 = 0x0316;
    pub const NET_PROP_B: u16 = 0x031c;
    pub const NET_PROP_C: u16 = 0x0323;
    pub const PUBLIC: u16 = 0x033f;
    pub const VISIBLE_PARAM: u16 = 0x0376;
    pub const CHAT_CODE: u16 = 0x0380;
    pub const CHAT_ID: u16 = 0x0381;
    pub const CHAT_LOCAL_ID: u16 = 0x0384;
    pub const CHAT_TEXT: u16 = 0x0386;
    pub const CHAT_DIRECTION: u16 = 0x0397;
    pub const NODE_ID: u16 = 0x01e1;
    pub const JOIN_NET_ARGS: u16 = 0x131b;
    pub const UPDATE_NET_ARGS: u16 = 0x132a;
    pub const CREATE_NET_ARGS: u16 = 0x132b;
    pub const VISIBLE_ARGS: u16 = 0x1344;
    pub const CHAT_ARGS: u16 = 0x1352;
}

/// Starts a command: request id then command code. Args are appended by caller.
fn head(req_id: u32, code: u32) -> Vec<Attr> {
    vec![Attr::u32(tag::REQ_ID, req_id), Attr::u32(tag::CMD, code)]
}

/// Encodes a network password into the wire blob (tag 0x030d).
///
/// Wire format: UTF-16LE(password + "\0") masked with a random one-time nonce of
/// the same byte length: `(utf16 ^ nonce) || nonce`.
pub fn encode_password_blob(password: &str) -> Vec<u8> {
    let mut utf16 = Vec::new();
    for u in password.encode_utf16() {
        utf16.extend_from_slice(&u.to_le_bytes());
    }
    utf16.extend_from_slice(&0u16.to_le_bytes());

    let n = utf16.len();
    let mut nonce = vec![0u8; n];
    // Without randomness the "mask" would be zeros and the password would go out
    // readable, so this must never be skipped.
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut nonce))
        .expect("/dev/urandom");
    let mut out = Vec::with_capacity(2 * n);
    for i in 0..n {
        out.push(utf16[i] ^ nonce[i]);
    }
    out.extend_from_slice(&nonce);
    out
}

/// Creates a new network (command 2).
pub fn create_network(
    req_id: u32,
    name: &str,
    password: &str,
    allow_without_password: bool,
) -> Vec<Attr> {
    let mut m = head(req_id, cmd::CREATE_NETWORK);
    m.push(Attr::container(
        tag::CREATE_NET_ARGS,
        vec![
            Attr::bool(tag::NET_PROP_A, allow_without_password),
            Attr::str(tag::NET_NAME, name),
            Attr::bytes(tag::PASSWORD_BLOB, encode_password_blob(password)),
        ],
    ));
    m
}

/// Joins an existing network (command 3). An empty password sends no blob at
/// all, like the original GUI: on a network that allows connect requests
/// without password this asks an administrator to approve the join.
/// `public` is for the networks that [`enum_public_networks`] lists.
pub fn join_network(req_id: u32, name: &str, password: &str, public: bool) -> Vec<Attr> {
    let mut m = head(req_id, cmd::JOIN_NETWORK);
    let mut args = vec![
        Attr::bool(tag::PUBLIC, public),
        Attr::str(tag::NET_NAME, name),
    ];
    if !password.is_empty() {
        args.push(Attr::bytes(tag::PASSWORD_BLOB, encode_password_blob(password)));
    }
    m.push(Attr::container(tag::JOIN_NET_ARGS, args));
    m
}

/// Turns the VPN on or off (command 4).
pub fn switch_power(req_id: u32, on: bool) -> Vec<Attr> {
    let mut m = head(req_id, cmd::SWITCH_POWER);
    m.push(Attr::bool(tag::POWER, on));
    m
}

/// Leaves a network (command 5).
pub fn leave_network(req_id: u32, net: [u8; 16]) -> Vec<Attr> {
    let mut m = head(req_id, cmd::LEAVE_NETWORK);
    m.push(Attr::guid(tag::NET_GUID, net));
    m
}

/// What an administrator does to a member. The service reads `0309` and `01e1`
/// at the top level, no container.
fn about_member(req_id: u32, code: u32, net: [u8; 16], node: u64) -> Vec<Attr> {
    let mut m = head(req_id, code);
    m.push(Attr::guid(tag::NET_GUID, net));
    m.push(Attr::new(tag::NODE_ID, Value::U64(node)));
    m
}

/// Lets an applicant into a network this machine administers (command 10).
pub fn approve_join(req_id: u32, net: [u8; 16], node: u64) -> Vec<Attr> {
    about_member(req_id, cmd::APPROVE_JOIN, net, node)
}

/// Removes a member or turns an applicant away (command 6).
pub fn kick_node(req_id: u32, net: [u8; 16], node: u64) -> Vec<Attr> {
    about_member(req_id, cmd::KICK_NODE, net, node)
}

/// Makes a member an administrator, or a plain member again (commands 16 and 17).
pub fn set_admin(req_id: u32, net: [u8; 16], node: u64, admin: bool) -> Vec<Attr> {
    about_member(req_id, if admin { cmd::GRANT_ADMIN } else { cmd::REVOKE_ADMIN }, net, node)
}

/// Connects this machine to a network it stays a member of, or not (command 8).
pub fn enable_network(req_id: u32, net: [u8; 16], enabled: bool) -> Vec<Attr> {
    let mut m = head(req_id, cmd::ENABLE_NETWORK);
    m.push(Attr::guid(tag::NET_GUID, net));
    m.push(Attr::bool(tag::ENABLED, enabled));
    m
}

/// Asks for the public networks whose name has `filter` in it (command 19).
pub fn enum_public_networks(req_id: u32, filter: &str) -> Vec<Attr> {
    let mut m = head(req_id, cmd::ENUM_PUBLIC_NETWORKS);
    m.push(Attr::str(tag::NET_NAME, filter));
    m
}

fn chat(req_id: u32, code: u32, args: Vec<Attr>) -> Vec<Attr> {
    let mut m = head(req_id, cmd::CHAT);
    m.push(Attr::container(tag::CHAT_ARGS, [vec![Attr::u32(tag::CHAT_CODE, code)], args].concat()));
    m
}

/// Opens a chat with one other person; the reply has its id.
pub fn chat_start(req_id: u32, node: u64) -> Vec<Attr> {
    chat(req_id, chat::START, vec![Attr::new(tag::NODE_ID, Value::U64(node))])
}

/// Sends a message. `local_id` is any number but 0.
pub fn chat_post(req_id: u32, id: u64, local_id: u32, text: &str) -> Vec<Attr> {
    chat(req_id, chat::POST, vec![
        Attr::new(tag::CHAT_ID, Value::U64(id)),
        Attr::u32(tag::CHAT_LOCAL_ID, local_id),
        Attr::new(tag::CHAT_TEXT, Value::Text(text.into())),
    ])
}

/// Asks for the last messages, as Radmin's window does when it opens a chat.
pub fn chat_history(req_id: u32, id: u64) -> Vec<Attr> {
    chat(req_id, chat::HISTORY, vec![
        Attr::new(tag::CHAT_ID, Value::U64(id)),
        Attr::u32(tag::CHAT_DIRECTION, chat::UP),
    ])
}

/// Deletes a network the user owns (command 15).
pub fn delete_network(req_id: u32, net: [u8; 16]) -> Vec<Attr> {
    let mut m = head(req_id, cmd::DELETE_NETWORK);
    m.push(Attr::guid(tag::NET_GUID, net));
    m
}

/// Renames this node (command 18).
pub fn change_alias(req_id: u32, alias: &str) -> Vec<Attr> {
    let mut m = head(req_id, cmd::CHANGE_ALIAS);
    m.push(Attr::str(tag::ALIAS, alias));
    m
}

/// Updates a network's name and properties (command 14).
/// If `new_password` is provided, tag 0x031c (change password) is true and tag 0x030d is included.
pub fn update_network(
    req_id: u32,
    net: [u8; 16],
    name: &str,
    allow_without_password: bool,
    block_new_members: bool,
    new_password: Option<&str>,
) -> Vec<Attr> {
    let mut m = head(req_id, cmd::UPDATE_NETWORK);
    let change_pw = new_password.is_some();
    let mut args = vec![
        Attr::guid(tag::NET_GUID, net),
        Attr::str(tag::NET_NAME, name),
        Attr::bool(tag::NET_PROP_A, allow_without_password),
        Attr::bool(tag::NET_PROP_C, block_new_members),
        Attr::bool(tag::NET_PROP_B, change_pw),
    ];
    if let Some(pw) = new_password {
        args.push(Attr::bytes(tag::PASSWORD_BLOB, encode_password_blob(pw)));
    }
    m.push(Attr::container(tag::UPDATE_NET_ARGS, args));
    m
}

/// Tells the service which nodes the window is showing (command 20). Sent every
/// ~3 s with `NO_REPLY`, mirroring the original GUI's heartbeat.
pub fn update_visible_nodes(nodes: &[u64]) -> Vec<Attr> {
    let mut m = head(NO_REPLY, cmd::UPDATE_VISIBLE_NODES);
    let args: Vec<Attr> = nodes
        .iter()
        .flat_map(|&id| {
            [
                Attr::new(tag::NODE_ID, Value::U64(id)),
                Attr::u32(tag::VISIBLE_PARAM, 0),
            ]
        })
        .collect();
    m.push(Attr::container(tag::VISIBLE_ARGS, args));
    m
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::{decode_body, encode_frame, FrameReader, Value};

    fn first(attrs: &[Attr], tag: u16) -> &Value {
        &attrs.iter().find(|a| a.tag == tag).unwrap().value
    }

    #[test]
    fn join_without_password_sends_no_blob() {
        let args = |pw: &str| match first(&join_network(1, "Room", pw, false), tag::JOIN_NET_ARGS) {
            Value::Container(c) => c.clone(),
            _ => panic!("join args"),
        };
        assert!(!args("").iter().any(|a| a.tag == tag::PASSWORD_BLOB));
        assert!(args("secret1").iter().any(|a| a.tag == tag::PASSWORD_BLOB));
    }

    #[test]
    fn approve_join_is_command_10_with_guid_and_node() {
        let m = approve_join(7, [0x11; 16], 42);
        assert_eq!(first(&m, tag::CMD), &Value::U32(10));
        assert_eq!(first(&m, tag::NET_GUID), &Value::Guid([0x11; 16]));
        assert_eq!(first(&m, tag::NODE_ID), &Value::U64(42));
    }

    #[test]
    fn member_and_network_commands() {
        let code = |m: &[Attr]| first(m, tag::CMD).clone();
        let m = kick_node(7, [0x11; 16], 42);
        assert_eq!((code(&m), first(&m, tag::NODE_ID)), (Value::U32(6), &Value::U64(42)));
        assert_eq!(code(&set_admin(7, [0x11; 16], 42, true)), Value::U32(16));
        assert_eq!(code(&set_admin(7, [0x11; 16], 42, false)), Value::U32(17));
        let m = enable_network(7, [0x11; 16], false);
        assert_eq!((code(&m), first(&m, 0x0316)), (Value::U32(8), &Value::Bool(false)));
        let m = enum_public_networks(7, "chess");
        assert_eq!((code(&m), first(&m, 0x0306)), (Value::U32(19), &Value::Str("chess".into())));
    }

    #[test]
    fn chat_commands_keep_the_order_of_radmins_window() {
        let args = |m: Vec<Attr>| match first(&m, 0x1352) {
            Value::Container(c) => c.iter().map(|a| (a.tag, a.value.clone())).collect::<Vec<_>>(),
            _ => panic!("chat args"),
        };
        assert_eq!(args(chat_start(1, 9)), [(0x0380, Value::U32(0)), (0x01e1, Value::U64(9))]);
        assert_eq!(args(chat_history(1, 5)), [(0x0380, Value::U32(9)), (0x0381, Value::U64(5)), (0x0397, Value::U32(0))]);
        let post = args(chat_post(1, 5, 3, "hi"));
        assert_eq!(post.iter().map(|a| a.0).collect::<Vec<_>>(), [0x0380, 0x0381, 0x0384, 0x0386]);
        assert_eq!(post[3].1, Value::Text("hi".into()));
    }

    #[test]
    fn switch_power_shape() {
        let m = switch_power(7, true);
        assert_eq!(first(&m, 0x034a), &Value::U32(7));
        assert_eq!(first(&m, 0x0300), &Value::U32(cmd::SWITCH_POWER));
        assert_eq!(first(&m, 0x0311), &Value::Bool(true));
    }

    #[test]
    fn leave_carries_guid() {
        let g = [0xab; 16];
        let m = leave_network(1, g);
        assert_eq!(first(&m, 0x0309), &Value::Guid(g));
    }

    #[test]
    fn visible_nodes_is_no_reply() {
        let m = update_visible_nodes(&[10, 20]);
        assert_eq!(first(&m, 0x034a), &Value::U32(NO_REPLY));
        let Value::Container(args) = first(&m, 0x1344) else {
            panic!("expected container");
        };
        // Two node ids -> two (id, param) pairs -> four attributes.
        assert_eq!(args.len(), 4);
    }

    #[test]
    fn command_survives_frame_roundtrip() {
        let m = change_alias(3, "nodo-teste");
        let frame = encode_frame(&m);
        let mut r = FrameReader::new();
        r.feed(&frame);
        let body = r.next_frame().unwrap();
        assert_eq!(decode_body(&body).unwrap(), m);
    }

    #[test]
    fn password_blob_decodes_back_via_halves_xor() {
        let pw = "MinhaSenha123";
        let blob = encode_password_blob(pw);
        let half = blob.len() / 2;
        assert_eq!(blob.len() % 2, 0);

        let mut decoded_bytes = Vec::with_capacity(half);
        for i in 0..half {
            decoded_bytes.push(blob[i] ^ blob[i + half]);
        }

        let mut u16_words = Vec::new();
        for chunk in decoded_bytes.chunks_exact(2) {
            u16_words.push(u16::from_le_bytes([chunk[0], chunk[1]]));
        }
        assert_eq!(u16_words.last(), Some(&0u16));
        u16_words.pop();
        let decoded_str = String::from_utf16(&u16_words).unwrap();
        assert_eq!(decoded_str, pw);
    }

    #[test]
    fn create_and_join_network_shapes() {
        let m_create = create_network(1, "SalaJogo", "senha123", true);
        assert_eq!(first(&m_create, 0x034a), &Value::U32(1));
        assert_eq!(first(&m_create, 0x0300), &Value::U32(cmd::CREATE_NETWORK));

        let m_join = join_network(2, "SalaJogo", "senha123", false);
        assert_eq!(first(&m_join, 0x034a), &Value::U32(2));
        assert_eq!(first(&m_join, 0x0300), &Value::U32(cmd::JOIN_NETWORK));
    }

    #[test]
    fn update_network_shape() {
        let guid = [0x55; 16];
        let m = update_network(3, guid, "MinhaSala", true, false, Some("NovaSenha"));
        assert_eq!(first(&m, 0x034a), &Value::U32(3));
        assert_eq!(first(&m, 0x0300), &Value::U32(cmd::UPDATE_NETWORK));
        let Value::Container(args) = first(&m, 0x132a) else {
            panic!("expected container");
        };
        assert_eq!(first(args, 0x0309), &Value::Guid(guid));
        assert_eq!(first(args, 0x0308), &Value::Bool(true));
        assert_eq!(first(args, 0x0323), &Value::Bool(false));
        assert_eq!(first(args, 0x031c), &Value::Bool(true));
        assert!(args.iter().any(|a| a.tag == 0x030d));

        let m_no_pw = update_network(4, guid, "MinhaSala", false, true, None);
        let Value::Container(args2) = first(&m_no_pw, 0x132a) else {
            panic!("expected container");
        };
        assert_eq!(first(args2, 0x031c), &Value::Bool(false));
        assert!(!args2.iter().any(|a| a.tag == 0x030d));
    }
}
