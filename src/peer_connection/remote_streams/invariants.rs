//! The module's invariants, verified after every change in debug builds.

use super::*;

impl RemoteStreams {
    /// Verifies the module's invariants, in debug builds.
    pub(super) fn check(&self, c: &Connection<'_>) {
        if !cfg!(debug_assertions) {
            return;
        }
        for (ssrc, stream) in &self.streams {
            let section = &self.sections[stream.section];
            assert!(!section.stopped, "{ssrc}: its section has stopped");
            assert!(section.streams.contains(ssrc), "{ssrc}: its section");
            match &stream.role {
                Role::Repair { of, flow } => {
                    let repaired = self
                        .streams
                        .get(of)
                        .expect("a repair flow repairs a stream");
                    let Role::Media(media) = &repaired.role else {
                        panic!("{ssrc} repairs {of}, itself a repair flow");
                    };
                    let known = match flow {
                        Flow::Rtx => media.rtx,
                        Flow::Fec => media.fec,
                    };
                    assert_eq!(known, Some(*ssrc), "{of} names its repair flow");
                    assert_eq!(repaired.section, stream.section, "{ssrc} and {of}");
                }
                Role::Media(media) => {
                    let repairs = [media.rtx, media.fec];
                    for repair in repairs.into_iter().flatten() {
                        let role = self.streams.get(&repair).map(|repair| &repair.role);
                        assert!(
                            matches!(role, Some(Role::Repair { of, .. }) if of == ssrc),
                            "{repair} repairs {ssrc}"
                        );
                    }
                    for info in &media.bound {
                        assert!(
                            info.ssrc == *ssrc || repairs.contains(&Some(info.ssrc)),
                            "{ssrc} holds the binding of {}",
                            info.ssrc
                        );
                    }
                    match &section.declares {
                        Declares::Nothing => assert_eq!(media.rid, ""),
                        Declares::Stream { ssrc: declared, .. } => assert_eq!(declared, ssrc),
                        Declares::Layers(rids) => assert!(rids.contains(&media.rid)),
                    }
                }
            }
        }
        let listed: usize = self.sections.iter().map(|s| s.streams.len()).sum();
        assert_eq!(listed, self.streams.len(), "sections list streams");
        assert!(self.ended.len() <= MAX_ENDED);
        for (i, section) in self.sections.iter().enumerate() {
            assert!(!(section.stopped && section.receiving), "section {i}");
            let mut layers = BTreeMap::new();
            for (_, _, media) in self.media_of(i) {
                *layers.entry(&media.rid).or_insert(0) += 1;
            }
            assert!(layers.values().all(|streams| *streams <= MAX_LAYER_STREAMS));
            assert!(layers.values().sum::<usize>() <= MAX_SECTION_STREAMS);
            if let Declares::Layers(rids) = &section.declares {
                assert!(rids.len() <= MAX_SECTION_STREAMS);
                assert!((1..rids.len()).all(|i| !rids[..i].contains(&rids[i])));
            }
        }
        for (i, transceiver) in c.transceivers.iter().enumerate() {
            let Some(receiver) = transceiver.receiver() else {
                continue;
            };
            let shown: Vec<_> = receiver.track().ssrcs().collect();
            assert_eq!(shown.len(), self.media_of(i).count(), "section {i}'s track");
            assert!(shown.iter().all(|ssrc| self.section_of(*ssrc) == Some(i)));
        }
        assert!(
            self.closed
                || c.stats
                    .inbound_rtp_streams
                    .keys()
                    .all(|ssrc| self.section_of(*ssrc).is_some()),
            "statistics of a stream that is gone"
        );
    }
}
