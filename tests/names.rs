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

//! The names that a program needs to decode and keep the values of a message, each of the
//! crate: this file names nothing else.

use oxirush_pfcp::*;

/// A value decoded borrowed and decoded to keep, by `decode_with` with each maker, and
/// by a function generic over the maker.
#[test]
fn a_value_is_decoded_with_either_maker() {
    fn decode<'i, 'a, M: MakeOctets<'i, 'a>>(octets: &'i [u8]) -> Option<NetworkInstance<'a>> {
        NetworkInstance::decode_with::<M>(octets)
    }
    struct Kept {
        instance: OwnedNetworkInstance,
    }
    let octets = b"\x08internet".to_vec();
    let borrowed = NetworkInstance::decode_with::<Borrowing>(&octets).unwrap();
    let kept = Kept {
        instance: NetworkInstance::decode_with::<Copying>(&octets).unwrap(),
    };
    assert_eq!(borrowed, kept.instance);
    assert_eq!(decode::<Copying>(&octets), Some(kept.instance.clone()));
    drop(octets);
    assert_eq!(kept.instance.0.len(), 9);
}
