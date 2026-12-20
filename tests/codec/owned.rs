/*
   OxiRush
   Copyright 2026 Valentin D'Emmanuele

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

   http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
*/

//! A message decoded to keep (`decode_owned`) is the message decoded (`decode`) then made
//! owned (`into_owned`): on each message of the captures, and on each truncation of three
//! messages of each type, as cut and with the Length of the cut, on which the two
//! decoders give one message or one error.

use super::*;

/// The octets of each message of tests/captures/messages.tsv.
fn captured() -> Vec<Vec<u8>> {
    include_str!("../captures/messages.tsv")
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| hex::decode(line.split('\t').nth(5).unwrap()).expect("hex"))
        .collect()
}

/// The two decoders agree on `octets`.
fn agree(octets: &[u8]) {
    match (Message::decode(octets), Message::decode_owned(octets)) {
        (Ok(borrowed), Ok(owned)) => {
            let kept: OwnedMessage = borrowed.clone().into_owned();
            assert_eq!(kept, owned, "{}", hex::encode(octets));
            assert_eq!(borrowed, owned, "{}", hex::encode(octets));
            assert_eq!(owned.encode().unwrap(), octets);
        }
        (Err(borrowed), Err(owned)) => assert_eq!(format!("{borrowed:?}"), format!("{owned:?}")),
        (borrowed, owned) => panic!(
            "decode {:?} and decode_owned {:?} of {}",
            borrowed.map(|_| ()),
            owned.map(|_| ()),
            hex::encode(octets)
        ),
    }
}

#[test]
fn a_message_decoded_to_keep_is_the_message_decoded_then_made_owned() {
    let messages = captured();
    assert!(messages.len() > 100);
    for octets in &messages {
        agree(octets);
    }
}

#[test]
fn the_two_decoders_agree_on_a_truncated_message() {
    let mut seen: Vec<(u8, usize)> = Vec::new();
    for octets in captured() {
        // Three messages of each message type, of three lengths
        if seen.iter().filter(|known| known.0 == octets[1]).count() == 3
            || seen.contains(&(octets[1], octets.len()))
        {
            continue;
        }
        seen.push((octets[1], octets.len()));
        for end in 0..octets.len() {
            agree(&octets[..end]);
            // The cut with its Length, which reaches the decoders of the IEs
            if end >= 4 {
                let mut cut = octets[..end].to_vec();
                cut[2..4].copy_from_slice(&((end - 4) as u16).to_be_bytes());
                agree(&cut);
            }
        }
    }
}
