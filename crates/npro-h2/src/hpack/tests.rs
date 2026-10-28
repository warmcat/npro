//! The decoder against RFC 7541 Appendix C, C's h2-oversized-headers
//! transcript, and each verdict.

extern crate alloc;

use alloc::vec::Vec;

use npro_h1::table::HeaderTable;
use npro_h1::token::{self, Lookup, Token};

use super::*;
use crate::frame::ErrorCode;

/// One of the RFC's examples: its block, the header list it decodes to,
/// and the dynamic table after it, newest first, with its size.
struct Vector {
    title: &'static str,
    block: &'static [u8],
    headers: &'static [(&'static [u8], &'static [u8])],
    dynamic: &'static [(&'static [u8], &'static [u8])],
    size: u32,
}

const C2: &[Vector] = &[
    Vector {
        title: "C.2.1.  Literal Header Field with Indexing",
        block: &[
            0x40, 0x0a, 0x63, 0x75, 0x73, 0x74, 0x6f, 0x6d, 0x2d, 0x6b, 0x65, 0x79, 0x0d, 0x63,
            0x75, 0x73, 0x74, 0x6f, 0x6d, 0x2d, 0x68, 0x65, 0x61, 0x64, 0x65, 0x72,
        ],
        headers: &[(b"custom-key", b"custom-header")],
        dynamic: &[(b"custom-key", b"custom-header")],
        size: 55,
    },
    Vector {
        title: "C.2.2.  Literal Header Field without Indexing",
        block: &[
            0x04, 0x0c, 0x2f, 0x73, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2f, 0x70, 0x61, 0x74, 0x68,
        ],
        headers: &[(b":path", b"/sample/path")],
        dynamic: &[],
        size: 0,
    },
    Vector {
        title: "C.2.3.  Literal Header Field Never Indexed",
        block: &[
            0x10, 0x08, 0x70, 0x61, 0x73, 0x73, 0x77, 0x6f, 0x72, 0x64, 0x06, 0x73, 0x65, 0x63,
            0x72, 0x65, 0x74,
        ],
        headers: &[(b"password", b"secret")],
        dynamic: &[],
        size: 0,
    },
    Vector {
        title: "C.2.4.  Indexed Header Field",
        block: &[0x82],
        headers: &[(b":method", b"GET")],
        dynamic: &[],
        size: 0,
    },
];

const C3: &[Vector] = &[
    Vector {
        title: "C.3.1.  First Request",
        block: &[
            0x82, 0x86, 0x84, 0x41, 0x0f, 0x77, 0x77, 0x77, 0x2e, 0x65, 0x78, 0x61, 0x6d, 0x70,
            0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d,
        ],
        headers: &[
            (b":method", b"GET"),
            (b":scheme", b"http"),
            (b":path", b"/"),
            (b":authority", b"www.example.com"),
        ],
        dynamic: &[(b":authority", b"www.example.com")],
        size: 57,
    },
    Vector {
        title: "C.3.2.  Second Request",
        block: &[
            0x82, 0x86, 0x84, 0xbe, 0x58, 0x08, 0x6e, 0x6f, 0x2d, 0x63, 0x61, 0x63, 0x68, 0x65,
        ],
        headers: &[
            (b":method", b"GET"),
            (b":scheme", b"http"),
            (b":path", b"/"),
            (b":authority", b"www.example.com"),
            (b"cache-control", b"no-cache"),
        ],
        dynamic: &[
            (b"cache-control", b"no-cache"),
            (b":authority", b"www.example.com"),
        ],
        size: 110,
    },
    Vector {
        title: "C.3.3.  Third Request",
        block: &[
            0x82, 0x87, 0x85, 0xbf, 0x40, 0x0a, 0x63, 0x75, 0x73, 0x74, 0x6f, 0x6d, 0x2d, 0x6b,
            0x65, 0x79, 0x0c, 0x63, 0x75, 0x73, 0x74, 0x6f, 0x6d, 0x2d, 0x76, 0x61, 0x6c, 0x75,
            0x65,
        ],
        headers: &[
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":path", b"/index.html"),
            (b":authority", b"www.example.com"),
            (b"custom-key", b"custom-value"),
        ],
        dynamic: &[
            (b"custom-key", b"custom-value"),
            (b"cache-control", b"no-cache"),
            (b":authority", b"www.example.com"),
        ],
        size: 164,
    },
];

const C4: &[Vector] = &[
    Vector {
        title: "C.4.1.  First Request",
        block: &[
            0x82, 0x86, 0x84, 0x41, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab,
            0x90, 0xf4, 0xff,
        ],
        headers: &[
            (b":method", b"GET"),
            (b":scheme", b"http"),
            (b":path", b"/"),
            (b":authority", b"www.example.com"),
        ],
        dynamic: &[(b":authority", b"www.example.com")],
        size: 57,
    },
    Vector {
        title: "C.4.2.  Second Request",
        block: &[
            0x82, 0x86, 0x84, 0xbe, 0x58, 0x86, 0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf,
        ],
        headers: &[
            (b":method", b"GET"),
            (b":scheme", b"http"),
            (b":path", b"/"),
            (b":authority", b"www.example.com"),
            (b"cache-control", b"no-cache"),
        ],
        dynamic: &[
            (b"cache-control", b"no-cache"),
            (b":authority", b"www.example.com"),
        ],
        size: 110,
    },
    Vector {
        title: "C.4.3.  Third Request",
        block: &[
            0x82, 0x87, 0x85, 0xbf, 0x40, 0x88, 0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xa9, 0x7d, 0x7f,
            0x89, 0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xb8, 0xe8, 0xb4, 0xbf,
        ],
        headers: &[
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":path", b"/index.html"),
            (b":authority", b"www.example.com"),
            (b"custom-key", b"custom-value"),
        ],
        dynamic: &[
            (b"custom-key", b"custom-value"),
            (b"cache-control", b"no-cache"),
            (b":authority", b"www.example.com"),
        ],
        size: 164,
    },
];

const C5: &[Vector] = &[
    Vector {
        title: "C.5.1.  First Response",
        block: &[
            0x48, 0x03, 0x33, 0x30, 0x32, 0x58, 0x07, 0x70, 0x72, 0x69, 0x76, 0x61, 0x74, 0x65,
            0x61, 0x1d, 0x4d, 0x6f, 0x6e, 0x2c, 0x20, 0x32, 0x31, 0x20, 0x4f, 0x63, 0x74, 0x20,
            0x32, 0x30, 0x31, 0x33, 0x20, 0x32, 0x30, 0x3a, 0x31, 0x33, 0x3a, 0x32, 0x31, 0x20,
            0x47, 0x4d, 0x54, 0x6e, 0x17, 0x68, 0x74, 0x74, 0x70, 0x73, 0x3a, 0x2f, 0x2f, 0x77,
            0x77, 0x77, 0x2e, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d,
        ],
        headers: &[
            (b":status", b"302"),
            (b"cache-control", b"private"),
            (b"date", b"Mon, 21 Oct 2013 20:13:21 GMT"),
            (b"location", b"https://www.example.com"),
        ],
        dynamic: &[
            (b"location", b"https://www.example.com"),
            (b"date", b"Mon, 21 Oct 2013 20:13:21 GMT"),
            (b"cache-control", b"private"),
            (b":status", b"302"),
        ],
        size: 222,
    },
    Vector {
        title: "C.5.2.  Second Response",
        block: &[0x48, 0x03, 0x33, 0x30, 0x37, 0xc1, 0xc0, 0xbf],
        headers: &[
            (b":status", b"307"),
            (b"cache-control", b"private"),
            (b"date", b"Mon, 21 Oct 2013 20:13:21 GMT"),
            (b"location", b"https://www.example.com"),
        ],
        dynamic: &[
            (b":status", b"307"),
            (b"location", b"https://www.example.com"),
            (b"date", b"Mon, 21 Oct 2013 20:13:21 GMT"),
            (b"cache-control", b"private"),
        ],
        size: 222,
    },
    Vector {
        title: "C.5.3.  Third Response",
        block: &[
            0x88, 0xc1, 0x61, 0x1d, 0x4d, 0x6f, 0x6e, 0x2c, 0x20, 0x32, 0x31, 0x20, 0x4f, 0x63,
            0x74, 0x20, 0x32, 0x30, 0x31, 0x33, 0x20, 0x32, 0x30, 0x3a, 0x31, 0x33, 0x3a, 0x32,
            0x32, 0x20, 0x47, 0x4d, 0x54, 0xc0, 0x5a, 0x04, 0x67, 0x7a, 0x69, 0x70, 0x77, 0x38,
            0x66, 0x6f, 0x6f, 0x3d, 0x41, 0x53, 0x44, 0x4a, 0x4b, 0x48, 0x51, 0x4b, 0x42, 0x5a,
            0x58, 0x4f, 0x51, 0x57, 0x45, 0x4f, 0x50, 0x49, 0x55, 0x41, 0x58, 0x51, 0x57, 0x45,
            0x4f, 0x49, 0x55, 0x3b, 0x20, 0x6d, 0x61, 0x78, 0x2d, 0x61, 0x67, 0x65, 0x3d, 0x33,
            0x36, 0x30, 0x30, 0x3b, 0x20, 0x76, 0x65, 0x72, 0x73, 0x69, 0x6f, 0x6e, 0x3d, 0x31,
        ],
        headers: &[
            (b":status", b"200"),
            (b"cache-control", b"private"),
            (b"date", b"Mon, 21 Oct 2013 20:13:22 GMT"),
            (b"location", b"https://www.example.com"),
            (b"content-encoding", b"gzip"),
            (
                b"set-cookie",
                b"foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1",
            ),
        ],
        dynamic: &[
            (
                b"set-cookie",
                b"foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1",
            ),
            (b"content-encoding", b"gzip"),
            (b"date", b"Mon, 21 Oct 2013 20:13:22 GMT"),
        ],
        size: 215,
    },
];

const C6: &[Vector] = &[
    Vector {
        title: "C.6.1.  First Response",
        block: &[
            0x48, 0x82, 0x64, 0x02, 0x58, 0x85, 0xae, 0xc3, 0x77, 0x1a, 0x4b, 0x61, 0x96, 0xd0,
            0x7a, 0xbe, 0x94, 0x10, 0x54, 0xd4, 0x44, 0xa8, 0x20, 0x05, 0x95, 0x04, 0x0b, 0x81,
            0x66, 0xe0, 0x82, 0xa6, 0x2d, 0x1b, 0xff, 0x6e, 0x91, 0x9d, 0x29, 0xad, 0x17, 0x18,
            0x63, 0xc7, 0x8f, 0x0b, 0x97, 0xc8, 0xe9, 0xae, 0x82, 0xae, 0x43, 0xd3,
        ],
        headers: &[
            (b":status", b"302"),
            (b"cache-control", b"private"),
            (b"date", b"Mon, 21 Oct 2013 20:13:21 GMT"),
            (b"location", b"https://www.example.com"),
        ],
        dynamic: &[
            (b"location", b"https://www.example.com"),
            (b"date", b"Mon, 21 Oct 2013 20:13:21 GMT"),
            (b"cache-control", b"private"),
            (b":status", b"302"),
        ],
        size: 222,
    },
    Vector {
        title: "C.6.2.  Second Response",
        block: &[0x48, 0x83, 0x64, 0x0e, 0xff, 0xc1, 0xc0, 0xbf],
        headers: &[
            (b":status", b"307"),
            (b"cache-control", b"private"),
            (b"date", b"Mon, 21 Oct 2013 20:13:21 GMT"),
            (b"location", b"https://www.example.com"),
        ],
        dynamic: &[
            (b":status", b"307"),
            (b"location", b"https://www.example.com"),
            (b"date", b"Mon, 21 Oct 2013 20:13:21 GMT"),
            (b"cache-control", b"private"),
        ],
        size: 222,
    },
    Vector {
        title: "C.6.3.  Third Response",
        block: &[
            0x88, 0xc1, 0x61, 0x96, 0xd0, 0x7a, 0xbe, 0x94, 0x10, 0x54, 0xd4, 0x44, 0xa8, 0x20,
            0x05, 0x95, 0x04, 0x0b, 0x81, 0x66, 0xe0, 0x84, 0xa6, 0x2d, 0x1b, 0xff, 0xc0, 0x5a,
            0x83, 0x9b, 0xd9, 0xab, 0x77, 0xad, 0x94, 0xe7, 0x82, 0x1d, 0xd7, 0xf2, 0xe6, 0xc7,
            0xb3, 0x35, 0xdf, 0xdf, 0xcd, 0x5b, 0x39, 0x60, 0xd5, 0xaf, 0x27, 0x08, 0x7f, 0x36,
            0x72, 0xc1, 0xab, 0x27, 0x0f, 0xb5, 0x29, 0x1f, 0x95, 0x87, 0x31, 0x60, 0x65, 0xc0,
            0x03, 0xed, 0x4e, 0xe5, 0xb1, 0x06, 0x3d, 0x50, 0x07,
        ],
        headers: &[
            (b":status", b"200"),
            (b"cache-control", b"private"),
            (b"date", b"Mon, 21 Oct 2013 20:13:22 GMT"),
            (b"location", b"https://www.example.com"),
            (b"content-encoding", b"gzip"),
            (
                b"set-cookie",
                b"foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1",
            ),
        ],
        dynamic: &[
            (
                b"set-cookie",
                b"foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1",
            ),
            (b"content-encoding", b"gzip"),
            (b"date", b"Mon, 21 Oct 2013 20:13:22 GMT"),
        ],
        size: 215,
    },
];

fn value_of(t: &HeaderTable<Vec<u8>>, name: &[u8]) -> Option<Vec<u8>> {
    if name.first() == Some(&b':') {
        let Lookup::Matched(tok) = token::lookup(name) else {
            return None;
        };
        return t.first(tok).map(<[u8]>::to_vec);
    }
    let mut with_colon = name.to_vec();
    with_colon.push(b':');
    match token::lookup(&with_colon) {
        Lookup::Matched(tok) if is_field_name(tok) => {
            let mut out = alloc::vec![0; t.total_len(tok)];
            t.copy(tok, &mut out).ok()?;
            Some(out)
        }
        Lookup::Matched(_) | Lookup::Prefix | Lookup::Nothing => {
            t.unknown(&with_colon).map(<[u8]>::to_vec)
        }
    }
}

fn dynamic(d: &Decoder<Vec<u8>>) -> Vec<(Vec<u8>, Vec<u8>)> {
    d.table()
        .entries()
        .map(|e| {
            (
                d.table().bytes(e.name).collect(),
                d.table().bytes(e.value).collect(),
            )
        })
        .collect()
}

/// Runs a sequence of the RFC's examples through one decoder, each into
/// a fresh header table, checking the headers and the dynamic table.
fn run(vectors: &[Vector], table_size: usize) {
    let mut d = Decoder::new(alloc::vec![0; table_size], 65536).unwrap();
    for v in vectors {
        let mut t = HeaderTable::new(alloc::vec![0; 1024]).unwrap();
        d.begin_block(Block::Request).unwrap();
        for &b in v.block {
            d.feed(b, Some(&mut t))
                .unwrap_or_else(|e| panic!("{}: {e}", v.title));
        }
        let ended = d.end_block().unwrap();
        assert!(!ended.oversized, "{}", v.title);
        for (name, value) in v.headers {
            assert_eq!(
                value_of(&t, name).as_deref(),
                Some(*value),
                "{}: {}",
                v.title,
                core::str::from_utf8(name).unwrap()
            );
        }
        let want: Vec<(Vec<u8>, Vec<u8>)> = v
            .dynamic
            .iter()
            .map(|(n, val)| (n.to_vec(), val.to_vec()))
            .collect();
        assert_eq!(dynamic(&d), want, "{}", v.title);
        assert_eq!(d.table().used(), v.size, "{}", v.title);
    }
}

#[test]
fn rfc_7541_c2_each_representation() {
    for v in C2 {
        run(core::slice::from_ref(v), 4096);
    }
}

#[test]
fn rfc_7541_c3_requests_without_huffman() {
    run(C3, 4096);
}

#[test]
fn rfc_7541_c4_requests_with_huffman() {
    run(C4, 4096);
}

#[test]
fn rfc_7541_c5_responses_without_huffman_in_256_bytes() {
    run(C5, 256);
}

#[test]
fn rfc_7541_c6_responses_with_huffman_in_256_bytes() {
    run(C6, 256);
}

fn decode(
    d: &mut Decoder<Vec<u8>>,
    kind: Block,
    block: &[u8],
    t: Option<&mut HeaderTable<Vec<u8>>>,
) -> Result<Ended, ConnError> {
    d.begin_block(kind)?;
    let mut t = t;
    for &b in block {
        d.feed(b, t.as_deref_mut())?;
    }
    d.end_block()
}

fn fresh() -> (Decoder<Vec<u8>>, HeaderTable<Vec<u8>>) {
    (
        Decoder::new(alloc::vec![0; 65536], 65536).unwrap(),
        HeaderTable::new(alloc::vec![0; 4096]).unwrap(),
    )
}

fn verdict(block: &[u8]) -> ConnError {
    let (mut d, mut t) = fresh();
    match decode(&mut d, Block::Request, block, Some(&mut t)) {
        Err(e) => e,
        Ok(ended) => panic!("{block:02x?} decoded: {ended:?}"),
    }
}

/// The transcript's three blocks: sid 1's 5027 bytes, which overflow a
/// 4096-byte table after `:authority` was entered in the dynamic table,
/// and enter `accept: x` after it was full; then sid 3 and 5, which take
/// both from the dynamic table.
#[test]
fn the_oversized_headers_transcript() {
    let (mut d, mut t) = fresh();
    let head = [0x82, 0x86, 0x84, 0x41, 0x09];
    let authority = b"sansio-h2";
    let ua = [0x0f, 0x2b, 0x7f, 0xb9, 0x16];
    let referer = [0x0f, 0x24, 0x7f, 0xd1, 0x0e];
    let accept = [0x53, 0x01, b'x'];
    let mut block = Vec::new();
    block.extend_from_slice(&head);
    block.extend_from_slice(authority);
    block.extend_from_slice(&ua);
    block.extend(core::iter::repeat_n(b'u', 3000));
    block.extend_from_slice(&referer);
    block.extend(core::iter::repeat_n(b'r', 2000));
    block.extend_from_slice(&accept);
    assert_eq!(block.len(), 5027);
    let ended = decode(&mut d, Block::Request, &block, Some(&mut t)).unwrap();
    assert_eq!(
        ended,
        Ended {
            oversized: true,
            list_overflow: false
        }
    );
    // the table was reset, and the connection's dynamic table is in step
    assert!(!t.is_present(Token::ColonMethod));
    assert_eq!(t.used(), 0);
    assert_eq!(
        dynamic(&d),
        [
            (b"accept".to_vec(), b"x".to_vec()),
            (b":authority".to_vec(), b"sansio-h2".to_vec())
        ]
    );
    // sid 3: both from the dynamic table, with their values
    let mut t3 = HeaderTable::new(alloc::vec![0; 4096]).unwrap();
    let sid3 = decode(
        &mut d,
        Block::Request,
        &[0x82, 0x86, 0x84, 0xbf, 0xbe],
        Some(&mut t3),
    )
    .unwrap();
    assert!(!sid3.oversized);
    assert_eq!(t3.first(Token::ColonMethod), Some(&b"GET"[..]));
    assert_eq!(t3.first(Token::ColonScheme), Some(&b"http"[..]));
    assert_eq!(t3.first(Token::ColonPath), Some(&b"/"[..]));
    assert_eq!(t3.first(Token::ColonAuthority), Some(&b"sansio-h2"[..]));
    assert_eq!(t3.first(Token::Accept), Some(&b"x"[..]));
    // sid 5: :authority only
    let mut t5 = HeaderTable::new(alloc::vec![0; 4096]).unwrap();
    decode(
        &mut d,
        Block::Request,
        &[0x82, 0x86, 0x84, 0xbf],
        Some(&mut t5),
    )
    .unwrap();
    assert_eq!(t5.first(Token::ColonAuthority), Some(&b"sansio-h2"[..]));
    assert!(!t5.is_present(Token::Accept));
}

#[test]
fn a_block_into_nothing_keeps_the_dynamic_table_in_step() {
    let (mut d, mut t) = fresh();
    // C.3.1 for a stream that is gone, then C.3.2 for a live one
    decode(&mut d, Block::Nowhere, C3[0].block, None).unwrap();
    assert_eq!(d.table().count(), 1);
    decode(&mut d, Block::Request, C3[1].block, Some(&mut t)).unwrap();
    assert_eq!(
        t.first(Token::ColonAuthority),
        Some(&b"www.example.com"[..])
    );
    assert_eq!(t.first(Token::CacheControl), Some(&b"no-cache"[..]));
    // trailers: decoded, never stored, no pseudo-header allowed
    let e = decode(&mut d, Block::Trailers, &[0x82], None).unwrap_err();
    assert_eq!(e.reason, "Pseudoheader in trailers");
}

#[test]
fn the_regress_artifact_case_a_zero_slot_table() {
    // a size update to 3, then an incremental insert with name index 27
    // (content-language) and a 16-byte value: C 35e67b35f
    let (mut d, mut t) = fresh();
    let mut block = alloc::vec![0x23, 0x5b, 0x10];
    block.extend_from_slice(b"0123456789abcdef");
    let ended = decode(&mut d, Block::Request, &block, Some(&mut t)).unwrap();
    assert!(!ended.oversized);
    assert_eq!(
        t.first(Token::ContentLanguage),
        Some(&b"0123456789abcdef"[..])
    );
    assert_eq!((d.table().size(), d.table().count()), (3, 0));
}

#[test]
fn name_and_value_verdicts_with_cs_reason() {
    let cases: &[(&[u8], ErrorCode, &str)] = &[
        (
            &[0x40, 0x00],
            ErrorCode::ProtocolError,
            "Zero-length header name",
        ),
        (
            &[0x40, 0x01, b'A', 0x01, b'x'],
            ErrorCode::ProtocolError,
            "Invalid literal hpack hdr name",
        ),
        (
            &[0x40, 0x03, b'a', b':', b'b', 0x01, b'x'],
            ErrorCode::ProtocolError,
            "Invalid literal hpack hdr name",
        ),
        (
            &[0x40, 0x04, b':', b'f', b'o', b'o', 0x01, b'x'],
            ErrorCode::ProtocolError,
            "Unknown pseudoheader",
        ),
        (
            &[0x00, 0x04, b':', b'f', b'o', b'o', 0x01, b'x'],
            ErrorCode::ProtocolError,
            "Unknown pseudoheader",
        ),
        (
            &[0x82, 0x82],
            ErrorCode::ProtocolError,
            "Duplicated pseudoheader",
        ),
        (
            &[0x53, 0x01, b'x', 0x82],
            ErrorCode::ProtocolError,
            "Pseudoheader after normal hdrs",
        ),
        (
            &[0x53, 0x02, b'a', b'\r'],
            ErrorCode::ProtocolError,
            "CR/LF/NUL in header value",
        ),
        (
            &[0x53, 0x01, 0x00],
            ErrorCode::ProtocolError,
            "CR/LF/NUL in header value",
        ),
        (
            &[0x44, 0x00],
            ErrorCode::ProtocolError,
            "Pseudoheader checks",
        ),
        (
            &[0x42, 0x00],
            ErrorCode::ProtocolError,
            "Pseudoheader checks",
        ),
        (
            &[0x44, 0x02, b'/', b'%'],
            ErrorCode::ProtocolError,
            "Unterminated escape in :path",
        ),
        (
            &[0x44, 0x03, b'/', b'%', b'z'],
            ErrorCode::ProtocolError,
            "Evil URI",
        ),
        (
            &[0x44, 0x02, b'/', 0x01],
            ErrorCode::ProtocolError,
            "Evil URI",
        ),
    ];
    for (block, code, reason) in cases {
        let e = verdict(block);
        assert_eq!((e.code, e.reason), (*code, *reason), "{block:02x?}");
    }
    // a ':' name too long to be any token's is an unknown pseudo-header
    // however it is represented
    let mut long = alloc::vec![0x40, 60, b':'];
    long.extend(core::iter::repeat_n(b'z', 59));
    long.extend_from_slice(&[0x01, b'x']);
    assert_eq!(verdict(&long).reason, "Unknown pseudoheader");
}

#[test]
fn index_integer_size_and_huffman_verdicts_with_cs_reason() {
    let cases: &[(&[u8], ErrorCode, &str)] = &[
        (&[0x80], ErrorCode::CompressionError, "hdr index 0 seen"),
        (
            &[0xff, 0x80, 0x01],
            ErrorCode::CompressionError,
            "index into empty dynamic table",
        ),
        (
            &[0xbe],
            ErrorCode::CompressionError,
            "index into empty dynamic table",
        ),
        (
            &[0x3f, 0xe2, 0xff, 0x03],
            ErrorCode::CompressionError,
            "Asked for header table bigger than we told",
        ),
        (
            &[0x3f, 0x80, 0x80, 0x80, 0x80, 0x01],
            ErrorCode::CompressionError,
            "HPACK integer exceeds uint32 range",
        ),
        (
            &[0xff, 0x80, 0x80, 0x80, 0x80, 0x01],
            ErrorCode::CompressionError,
            "HPACK integer exceeds uint32 range",
        ),
        (
            &[0x53, 0x7f, 0x80, 0x80, 0x80, 0x80, 0x01],
            ErrorCode::CompressionError,
            "HPACK integer exceeds uint32 range",
        ),
        (
            &[0x20],
            ErrorCode::CompressionError,
            "dyntable resize last in headers",
        ),
        (
            &[0x53, 0x01],
            ErrorCode::CompressionError,
            "hpack incomplete",
        ),
        (
            &[0x53, 0x84, 0xff, 0xff, 0xff, 0xff],
            ErrorCode::CompressionError,
            "Huffman EOT seen",
        ),
        (
            &[0x53, 0x81, 0x1e],
            ErrorCode::CompressionError,
            "Huffman padding excessive or wrong",
        ),
    ];
    for (block, code, reason) in cases {
        let e = verdict(block);
        assert_eq!((e.code, e.reason), (*code, *reason), "{block:02x?}");
    }
    // a four-byte continuation is taken: 0x7f + 0x0fff_ffff, past any
    // table with entries in it
    let (mut d, mut t) = fresh();
    decode(&mut d, Block::Request, C3[0].block, Some(&mut t)).unwrap();
    let e = decode(
        &mut d,
        Block::Request,
        &[0xff, 0xff, 0xff, 0xff, 0x7f],
        Some(&mut t),
    )
    .unwrap_err();
    assert_eq!(e.reason, "index out of range");
}

#[test]
fn a_verdict_stops_the_decoder() {
    let (mut d, mut t) = fresh();
    d.begin_block(Block::Request).unwrap();
    let e = d.feed(0x80, Some(&mut t)).unwrap_err();
    assert_eq!(d.feed(0x82, Some(&mut t)), Err(e));
    assert_eq!(d.end_block(), Err(e));
    assert_eq!(d.begin_block(Block::Request), Err(e));
}

#[test]
fn a_headers_frame_mid_field_is_refused() {
    let (mut d, mut t) = fresh();
    d.begin_block(Block::Request).unwrap();
    d.feed(0x53, Some(&mut t)).unwrap();
    assert!(!d.at_boundary());
    let e = d.begin_block(Block::Request).unwrap_err();
    assert_eq!(
        (e.code, e.reason),
        (ErrorCode::CompressionError, "HEADERS mid hpack field")
    );
}

#[test]
fn a_size_update_over_the_advertised_size_is_clamped() {
    let mut d = Decoder::new(alloc::vec![0; 4096], 65536).unwrap();
    let mut t = HeaderTable::new(alloc::vec![0; 4096]).unwrap();
    let mut block = alloc::vec![0x3f, 0xe2, 0xff, 0x03];
    block.extend_from_slice(C3[0].block);
    decode(&mut d, Block::Request, &block, Some(&mut t)).unwrap();
    assert_eq!((d.table().size(), d.table().count()), (4096, 1));
}

#[test]
fn a_size_update_to_zero_clears_and_a_small_one_evicts() {
    let (mut d, mut t) = fresh();
    let mut cleared = alloc::vec![0x20];
    cleared.extend_from_slice(C3[0].block);
    decode(&mut d, Block::Request, &cleared, Some(&mut t)).unwrap();
    assert_eq!((d.table().size(), d.table().count()), (65536, 1));
    let mut shrunk = alloc::vec![0x3f, 0x45];
    shrunk.extend_from_slice(C3[1].block);
    decode(&mut d, Block::Request, &shrunk, Some(&mut t)).unwrap();
    assert_eq!(
        (d.table().size(), d.table().count(), d.table().used()),
        (100, 1, 53)
    );
}

#[test]
fn the_list_size_limit_counts_the_blocks_bytes() {
    let mut d = Decoder::new(alloc::vec![0; 4096], 8).unwrap();
    let mut t = HeaderTable::new(alloc::vec![0; 4096]).unwrap();
    let ended = decode(&mut d, Block::Request, C3[0].block, Some(&mut t)).unwrap();
    assert_eq!(
        ended,
        Ended {
            oversized: true,
            list_overflow: true
        }
    );
    assert!(!t.is_present(Token::ColonMethod));
    // the dynamic table is still updated
    assert_eq!(d.table().count(), 1);
    // trailers over it: flagged for the stream's RST
    let trailers = decode(
        &mut d,
        Block::Trailers,
        &[0x53, 0x08, b'1', b'2', b'3', b'4', b'5', b'6', b'7', b'8'],
        None,
    )
    .unwrap();
    assert!(trailers.list_overflow);
    // for no stream: the connection's
    let e = decode(&mut d, Block::Nowhere, C3[0].block, None).unwrap_err();
    assert_eq!(e.code, ErrorCode::EnhanceYourCalm);
}

#[test]
fn a_path_is_decoded_as_the_h1_target_is_and_the_method_aliases_later() {
    let (mut d, mut t) = fresh();
    let mut block = alloc::vec![0x82, 0x86, 0x44, 0x12];
    block.extend_from_slice(b"/a/../b%41?x=1&y=2");
    decode(&mut d, Block::Request, &block, Some(&mut t)).unwrap();
    assert_eq!(t.first(Token::ColonPath), Some(&b"/bA"[..]));
    let args: Vec<&[u8]> = t.fragments(Token::UriArgs).collect();
    assert_eq!(args, [&b"x=1"[..], b"y=2"]);
    assert!(!t.is_present(Token::GetUri));
    t.alias(Token::GetUri, Token::ColonPath).unwrap();
    assert_eq!(t.first(Token::GetUri), Some(&b"/bA"[..]));
}

#[test]
fn an_indexed_path_keeps_its_raw_value_and_decodes_again() {
    let (mut d, mut t) = fresh();
    let mut block = alloc::vec![0x44, 0x05];
    block.extend_from_slice(b"/a%41");
    decode(&mut d, Block::Request, &block, Some(&mut t)).unwrap();
    assert_eq!(t.first(Token::ColonPath), Some(&b"/aA"[..]));
    assert_eq!(dynamic(&d)[0].1, b"/a%41");
    let mut again = HeaderTable::new(alloc::vec![0; 4096]).unwrap();
    decode(&mut d, Block::Request, &[0xbe], Some(&mut again)).unwrap();
    assert_eq!(again.first(Token::ColonPath), Some(&b"/aA"[..]));
}

#[test]
fn repeats_chain_with_no_space() {
    let (mut d, mut t) = fresh();
    // two cookies, one literal and one from the table
    let mut block = alloc::vec![0x60, 0x03];
    block.extend_from_slice(b"a=1");
    block.extend_from_slice(&[0x7e, 0x03]);
    block.extend_from_slice(b"b=2");
    decode(&mut d, Block::Request, &block, Some(&mut t)).unwrap();
    let mut out = [0u8; 16];
    let n = t.copy(Token::Cookie, &mut out).unwrap();
    assert_eq!(&out[..n], b"a=1;b=2");
}

#[test]
fn unknown_names_are_kept_however_long_and_seen_again_by_index() {
    let (mut d, mut t) = fresh();
    let long = [b'z'; 60];
    let mut block = alloc::vec![0x40, 60];
    block.extend_from_slice(&long);
    block.extend_from_slice(&[0x01, b'v']);
    decode(&mut d, Block::Request, &block, Some(&mut t)).unwrap();
    let mut want = long.to_vec();
    want.push(b':');
    assert_eq!(t.unknown(&want), Some(&b"v"[..]));
    let mut again = HeaderTable::new(alloc::vec![0; 4096]).unwrap();
    decode(&mut d, Block::Request, &[0xbe], Some(&mut again)).unwrap();
    assert_eq!(again.unknown(&want), Some(&b"v"[..]));
}

#[test]
fn a_name_longer_than_a_tokens_spelling_is_unknown() {
    let (mut d, mut t) = fresh();
    let mut block = alloc::vec![0x00, 0x05];
    block.extend_from_slice(b"hosts");
    block.extend_from_slice(&[0x01, b'x']);
    decode(&mut d, Block::Request, &block, Some(&mut t)).unwrap();
    assert!(!t.is_present(Token::Host));
    assert_eq!(t.unknown(b"hosts:"), Some(&b"x"[..]));
}

#[test]
fn a_status_in_a_request_is_the_streams_to_refuse() {
    let (mut d, mut t) = fresh();
    decode(&mut d, Block::Request, &[0x88], Some(&mut t)).unwrap();
    assert_eq!(t.first(Token::ColonStatus), Some(&b"200"[..]));
}

#[test]
fn an_oversized_value_resets_the_table() {
    // a 4096 table, a 5000-byte value
    let (mut d, mut t) = fresh();
    let mut block = alloc::vec![0x0f, 0x2b, 0x7f, 0x89, 0x26];
    block.extend(core::iter::repeat_n(b'u', 5000));
    block.extend_from_slice(&[0x53, 0x01, b'x']);
    let ended = decode(&mut d, Block::Request, &block, Some(&mut t)).unwrap();
    assert!(ended.oversized && !ended.list_overflow);
    assert!(!t.is_present(Token::UserAgent) && !t.is_present(Token::Accept));
}

#[test]
fn running_out_of_fragment_slots_is_oversized_too() {
    let (mut d, mut t) = fresh();
    let mut block = Vec::new();
    for _ in 0..100 {
        block.extend_from_slice(&[0x53, 0x01, b'x']);
    }
    let ended = decode(&mut d, Block::Request, &block, Some(&mut t)).unwrap();
    assert!(ended.oversized);
}
