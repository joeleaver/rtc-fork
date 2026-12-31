//! The table by itself. `check` verifies its invariants after every change here too.

use super::test_support::*;
use super::*;
use std::collections::BTreeSet;

/// splitmix64
struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        usize::try_from((z ^ (z >> 31)) % n as u64).unwrap()
    }

    fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }

    fn pick<T: Clone>(&mut self, of: &[T]) -> T {
        of[self.below(of.len())].clone()
    }
}

/// A section as the peer means it. Its id is never used again, unlike its index and its MID.
#[derive(Clone)]
struct Meant {
    id: usize,
    mid: String,
    codecs: Vec<PayloadType>,
    receiving: bool,
    /// The peer has been told that it may send here, and has not heard otherwise.
    sends: bool,
    /// The open offer lets the peer send here.
    offered: bool,
    stopped: bool,
    declares: Declares,
}

/// Says from the peer's words alone where each packet belongs.
#[derive(Default)]
struct Oracle {
    sections: Vec<Meant>,
    owner: BTreeMap<SSRC, usize>,
    /// The streams of stopped sections that nothing has named since.
    ended: BTreeSet<SSRC>,
}

struct Sent {
    ssrc: SSRC,
    payload_type: PayloadType,
    sequence: u16,
    mid: Option<String>,
    rid: Option<String>,
}

impl Oracle {
    fn section(&self, id: usize) -> Option<&Meant> {
        self.sections.iter().find(|section| section.id == id)
    }

    /// The section that may take a stream nobody has.
    fn takes(&self, sent: &Sent, negotiated: bool) -> Option<usize> {
        let section = if let Some(mid) = &sent.mid {
            let named = |s: &&Meant| !s.stopped && s.mid == *mid;
            self.sections.iter().find(named)?
        } else {
            let mut senders = self.sections.iter().filter(|s| {
                (s.sends || (!negotiated && s.offered)) && s.codecs.contains(&sent.payload_type)
            });
            let section = senders.next()?;
            if senders.next().is_some() || self.ended.contains(&sent.ssrc) {
                return None;
            }
            section
        };
        let fits = match &section.declares {
            Declares::Nothing => true,
            Declares::Stream { .. } => false,
            Declares::Layers(rids) => {
                sent.mid.is_some() && sent.rid.as_ref().is_some_and(|rid| rids.contains(rid))
            }
        };
        let is_media =
            section.codecs.contains(&sent.payload_type) && !matches!(sent.payload_type, 97 | 98);
        (section.receiving && fits && is_media).then_some(section.id)
    }

    /// Where the packet belongs, given the table's stream of its SSRC, if there is one.
    fn belongs(&mut self, sent: &Sent, known: Option<&Stream>, negotiated: bool) -> Option<usize> {
        let ssrc = sent.ssrc;
        let owner = known.and_then(|_| self.section(*self.owner.get(&ssrc)?));
        if let (Some(known), Some(owner)) = (known, owner) {
            let declared = owner.receiving && matches!(owner.declares, Declares::Stream { .. });
            let moves = !declared && sent.mid.as_ref().is_some_and(|mid| *mid != owner.mid);
            if !moves {
                let is_media = match known.role {
                    Role::Media(_) => true,
                    // Its payload is that of the media it repairs.
                    Role::Repair { flow, .. } => {
                        flow == Flow::Rtx && sent.payload_type == 97 && owner.codecs.contains(&97)
                    }
                };
                return is_media.then_some(owner.id);
            }
            let behind = known.sequence.map(|n| n.wrapping_sub(sent.sequence));
            if behind.is_some_and(|behind| behind < REORDERED) {
                return None;
            }
        }
        self.owner.remove(&ssrc);
        let section = self.takes(sent, negotiated)?;
        self.ended.remove(&ssrc);
        self.owner.insert(ssrc, section);
        Some(section)
    }
}

struct Run {
    random: Random,
    table: Table,
    oracle: Oracle,
    /// The last sequence number of each SSRC.
    sequences: BTreeMap<SSRC, u16>,
    ids: usize,
    delivered: usize,
}

impl Run {
    fn ssrc(&mut self) -> SSRC {
        // A few that collide often, and many that fill the sections.
        let of = if self.random.one_in(3) { 10_000 } else { 12 };
        self.random.below(of) as SSRC + 1
    }

    fn add_section(&mut self) {
        let mut codecs = video_codecs();
        match self.random.below(3) {
            0 => codecs.push(codec(100, "video/VP9", "")),
            1 => codecs = vec![codec(101, "video/AV1", "")],
            _ => {}
        }
        let stopped = self.oracle.sections.iter().filter(|s| s.stopped);
        let mids: Vec<_> = stopped.map(|s| s.mid.clone()).collect();
        // The name of a section that is over may be used again.
        let mid = if !mids.is_empty() && self.random.one_in(2) {
            self.random.pick(&mids)
        } else {
            format!("m{}", self.ids)
        };
        self.oracle.sections.push(Meant {
            id: self.ids,
            mid: mid.clone(),
            codecs: codecs.iter().map(|codec| codec.payload_type).collect(),
            receiving: false,
            sends: false,
            offered: false,
            stopped: false,
            declares: Declares::Nothing,
        });
        self.ids += 1;
        self.table.add_section_named(codecs, mid);
    }

    fn describe(&mut self) {
        let mut sections = vec![];
        let mut claimed = BTreeMap::new();
        for i in 0..self.oracle.sections.len() {
            let section = &mut self.oracle.sections[i];
            if section.stopped && section.sends && self.random.one_in(3) {
                sections.push(Some(Declares::Nothing)); // an answer from before the stop
                continue;
            }
            if section.stopped || self.random.one_in(5) {
                section.receiving = false;
                section.sends = false;
                sections.push(None);
                continue;
            }
            let declares = match self.random.below(4) {
                0 => {
                    let mut repair = || self.random.one_in(2).then(|| self.ssrc());
                    let (rtx, fec) = (repair(), repair());
                    declared(self.ssrc(), rtx, fec)
                }
                1 => {
                    let names = ["a", "b", "c", "b", ""];
                    let count = self.random.below(4) + 1;
                    let rids: Vec<_> = (0..count).map(|_| self.random.pick(&names)).collect();
                    layers(&rids)
                }
                _ => Declares::Nothing,
            };
            let section = &mut self.oracle.sections[i];
            section.receiving = true;
            section.sends = true;
            section.declares = declares.clone();
            if let Declares::Stream { ssrc, rtx, fec } = declares {
                for ssrc in [Some(ssrc), rtx, fec].into_iter().flatten() {
                    claimed.entry(ssrc).or_insert(section.id);
                }
            }
            sections.push(Some(declares));
        }
        self.oracle.ended.retain(|ssrc| !claimed.contains_key(ssrc));
        self.oracle.owner.extend(claimed);
        self.table.describe_with(sections);
    }

    fn offer(&mut self) {
        let mut offered = vec![];
        for (i, section) in self.oracle.sections.iter_mut().enumerate() {
            section.offered = !section.stopped && self.random.one_in(2);
            if section.offered {
                offered.push(i);
            }
        }
        self.table.offer(&offered);
    }

    fn stop(&mut self, section: usize) {
        for ssrc in self.table.ssrcs() {
            if self.table.streams.section_of(ssrc) == Some(section) {
                self.oracle.ended.insert(ssrc);
            }
        }
        self.table.stop(section);
        self.oracle.sections[section].stopped = true;
        self.oracle.sections[section].receiving = false;
    }

    fn packet(&mut self) {
        let ssrc = self.ssrc();
        let last = self.sequences.entry(ssrc).or_insert(65_500);
        let late = self.random.one_in(6);
        let sequence = if late {
            last.wrapping_sub(self.random.below(5) as u16)
        } else {
            *last = last.wrapping_add(1);
            *last
        };
        let mids: Vec<_> = self.oracle.sections.iter().map(|s| s.mid.clone()).collect();
        let mid = match self.random.below(8) {
            0 => Some("elsewhere".to_owned()),
            1..=3 => Some(self.random.pick(&mids)),
            _ => None,
        };
        let rid = self.random.pick(&["a", "b", "c", "unknown"]).to_owned();
        let sent = Sent {
            ssrc,
            payload_type: self.random.pick(&[96, 96, 96, 97, 98, 100, 101, 102]),
            sequence,
            mid,
            rid: self.random.one_in(2).then_some(rid),
        };
        let known = self.table.streams.streams.get(&ssrc);
        let belongs = self.oracle.belongs(&sent, known, self.table.negotiated);
        let delivered = self.table.deliver(&packet(
            ssrc,
            sent.payload_type,
            sequence,
            sent.mid.as_ref().map(String::as_bytes),
            sent.rid.as_ref().map(String::as_bytes),
        ));
        let delivered = delivered.map(|section| self.oracle.sections[section].id);
        assert_eq!(delivered, belongs, "ssrc {ssrc}");
        self.delivered += usize::from(delivered.is_some());
    }

    fn step(&mut self) {
        let sections = self.oracle.sections.len();
        match self.random.below(200) {
            0..=3 => self.describe(),
            4 | 5 if sections < 5 => self.add_section(),
            6 => {
                let section = self.random.below(sections);
                self.stop(section);
            }
            7 | 8 => {
                let section = self.random.below(sections);
                if self.oracle.sections[section].stopped && sections > 1 {
                    self.table.remove(section);
                    self.oracle.sections.remove(section);
                }
            }
            9 | 10 => self.offer(),
            11 => self.table.negotiated = true, // rolled back
            _ => self.packet(),
        }

        // Each stream is its owner's, and nothing else is kept anywhere.
        let known = self.table.ssrcs();
        for ssrc in &known {
            if let Some(section) = self.table.streams.section_of(*ssrc) {
                let id = self.oracle.sections[section].id;
                assert_eq!(self.oracle.owner.get(ssrc), Some(&id), "ssrc {ssrc}");
            }
        }
        assert!(known.len() <= self.oracle.sections.len() * MAX_SECTION_STREAMS);
        assert!(self.table.stats.inbound_rtp_streams.len() <= known.len());
        let live = self.table.recorder.live();
        assert!(live.iter().all(|ssrc| known.contains(ssrc)));
    }
}

/// Whatever the peer describes and sends, in whatever order, a packet is delivered to exactly the
/// section the oracle finds from its words, or to nobody.
#[test]
fn any_sequence_keeps_every_stream_on_its_section() {
    let mut delivered = 0;
    for seed in 0..200 {
        let mut run = Run {
            random: Random(seed),
            table: Table::new(vec![]),
            oracle: Oracle::default(),
            sequences: BTreeMap::new(),
            ids: 0,
            delivered: 0,
        };
        for _ in 0..3 {
            run.add_section();
        }
        run.describe();
        for _ in 0..1500 {
            run.step();
        }
        run.table.close();
        assert!(run.table.ssrcs().is_empty());
        assert!(run.table.recorder.live().is_empty());
        delivered += run.delivered;
    }
    // The runs are not idle.
    assert!(delivered > 20_000, "{delivered}");
}

/// A layer, a section and the names of its layers are each kept to a fixed number, over any
/// number of descriptions, and the stream being sent is always among those kept.
#[test]
fn what_a_section_keeps_is_bounded() {
    let mut table = Table::new(vec![video_codecs()]);
    let mut names: Vec<String> = (0..100).map(|i| format!("l{i}")).collect();
    names.extend(names.clone()); // each twice
    let mut ssrc = 10;
    for round in 0..4 {
        table.describe(vec![Declares::Layers(names.clone())]);
        // A coding for each stream, and one for each layer that has none.
        assert!(table.streams.codings(0).len() <= 2 * MAX_SECTION_STREAMS);
        for name in &names[..MAX_SECTION_STREAMS] {
            for _ in 0..3 {
                ssrc += 1;
                table.deliver(&packet(ssrc, 96, 1, Some(b"0"), Some(name.as_bytes())));
                assert_eq!(table.deliver(&packet(ssrc, 96, 2, None, None)), Some(0));
            }
        }
        assert_eq!(table.ssrcs().len(), MAX_SECTION_STREAMS, "{round}");
    }

    // One layer has its own, smaller number.
    table.describe(vec![Declares::Nothing]);
    assert_eq!(table.ssrcs().len(), MAX_LAYER_STREAMS);
    for i in 0..3 * MAX_LAYER_STREAMS as u16 {
        table.deliver(&packet(ssrc, 96, 3 + i, None, None));
        table.deliver(&packet(100_000 + SSRC::from(i), 96, 1, None, None));
    }
    assert_eq!(
        table.streams.section_of(ssrc),
        Some(0),
        "the one being sent stays"
    );
    assert_eq!(table.ssrcs().len(), MAX_LAYER_STREAMS);
    assert_eq!(table.recorder.live().len(), MAX_LAYER_STREAMS);
    assert_eq!(table.stats.inbound_rtp_streams.len(), MAX_LAYER_STREAMS);
}

/// Late packets of a section that is over reach nobody, though another one could take their
/// payload type, until a MID or a description names their SSRC anew.
#[test]
fn late_packets_of_a_stopped_section_are_nobodys() {
    let mut table = Table::new(vec![video_codecs(), video_codecs(), video_codecs()]);
    table.describe(vec![declared(1, Some(2), None), Declares::Nothing]);
    assert_eq!(table.deliver(&packet(1, 96, 1, None, None)), Some(0));
    assert_eq!(table.deliver(&packet(3, 96, 1, Some(b"1"), None)), Some(1));
    table.stop(0);
    assert_eq!(table.ssrcs(), [3]);
    assert_eq!(table.recorder.live(), [3]);
    assert!(!table.stats.inbound_rtp_streams.contains_key(&1));
    for (ssrc, payload_type) in [(1, 96), (2, 97)] {
        assert_eq!(
            table.deliver(&packet(ssrc, payload_type, 2, None, None)),
            None
        );
        assert_eq!(
            table.deliver(&packet(ssrc, payload_type, 3, Some(b"0"), None)),
            None
        );
    }
    assert_eq!(table.deliver(&packet(1, 96, 4, Some(b"1"), None)), Some(1));
    table.stop(1);
    table.describe_with(vec![None, None, Some(declared(3, None, None))]);
    assert_eq!(table.deliver(&packet(1, 96, 5, None, None)), None);
    assert_eq!(table.deliver(&packet(3, 96, 2, None, None)), Some(2));
}

/// A payload type tells the section when one section alone may be sent it. Those are the ones set
/// up to receive it, and those an open offer adds (RFC 8843 9.2).
#[test]
fn a_payload_type_tells_the_section_only_when_it_is_certain() {
    let mut table = Table::new(vec![video_codecs()]);
    table.describe(vec![Declares::Nothing]);
    // An open offer that has no other section for it changes nothing.
    for offered in [&[][..], &[0]] {
        table.offer(offered);
        let ssrc = 10 + offered.len() as SSRC;
        assert_eq!(table.deliver(&packet(ssrc, 96, 1, None, None)), Some(0));
    }
    // A retransmission or FEC packet opens nothing, whatever it names.
    for payload_type in [97, 98] {
        assert_eq!(table.deliver(&packet(2, payload_type, 1, None, None)), None);
        assert_eq!(
            table.deliver(&packet(2, payload_type, 2, Some(b"0"), None)),
            None
        );
    }

    table.add_section(video_codecs());
    table.offer(&[0, 1]);
    assert_eq!(table.deliver(&packet(3, 96, 1, None, None)), None);
    table.describe(vec![Declares::Nothing, Declares::Nothing]);
    assert_eq!(table.deliver(&packet(3, 96, 2, None, None)), None);
    assert_eq!(table.deliver(&packet(4, 96, 1, Some(b"1"), None)), Some(1));
    // The far side sends on a section that is stopped here until it has answered.
    table.stop(1);
    assert_eq!(table.deliver(&packet(3, 96, 3, None, None)), None);
    table.describe(vec![Declares::Nothing, Declares::Nothing]);
    assert_eq!(table.deliver(&packet(3, 96, 4, None, None)), None);
    // Then the other is alone, but not with the streams the stopped one had.
    table.describe_with(vec![Some(Declares::Nothing), None]);
    assert_eq!(table.deliver(&packet(3, 96, 5, None, None)), Some(0));
    assert_eq!(table.deliver(&packet(4, 96, 2, None, None)), None);
}

/// A stream goes to the section its latest packet names, and a late packet that names the section
/// it left does not take it back (RFC 8843 9.2).
#[test]
fn a_stream_moves_with_its_mid() {
    let mut table = Table::new(vec![video_codecs(), video_codecs()]);
    table.describe(vec![Declares::Nothing, Declares::Nothing]);
    assert_eq!(
        table.deliver(&packet(1, 96, 65_535, Some(b"0"), None)),
        Some(0)
    );
    let header = packet(1, 96, 1, Some(b"1"), None);
    assert!(matches!(
        table.arrive(&header),
        Arrival::Opened(Opened { section: 1, .. })
    ));
    assert_eq!(
        table.arrive(&packet(1, 96, 65_534, Some(b"0"), None)),
        Arrival::Late
    );
    assert_eq!(table.deliver(&packet(1, 96, 2, None, None)), Some(1));
    assert_eq!(table.recorder.live(), [1]);
    // A section that does not exist has it: nobody.
    assert_eq!(table.deliver(&packet(1, 96, 3, Some(b"9"), None)), None);
    assert!(table.recorder.live().is_empty());
}
