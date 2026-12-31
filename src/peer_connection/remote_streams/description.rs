//! What a description changes: an applied one, and an offer while it is open.

use super::*;

impl RemoteStreams {
    /// An offer opens, ours or theirs: what the far side may send once it is answered, or before
    /// that, by section. A section that is new has an index beyond those there are.
    pub(crate) fn offer(&mut self, sections: &[(usize, Vec<PayloadType>)]) {
        self.offered = self.agreed.clone();
        for (section, payload_types) in sections {
            self.offered.add(*section, payload_types);
        }
    }

    /// Applies a description that is agreed on, one entry for each section. `claims` are all the
    /// SSRCs it names, with their sections, in its order: of two sections that name the same
    /// one, the first has it.
    pub(crate) fn describe(
        &mut self,
        c: &mut Connection<'_>,
        described: Vec<Described>,
        claims: &[(SSRC, usize)],
    ) {
        self.names = Names::negotiated(c.media_engine);
        let mut owners = BTreeMap::new();
        for (ssrc, section) in claims {
            owners.entry(*ssrc).or_insert(*section);
        }
        self.release_where(c, |ssrc, stream| {
            owners.get(&ssrc).is_some_and(|o| *o != stream.section)
        });
        self.ended.retain(|ssrc| !owners.contains_key(ssrc));

        for (section, described) in described.into_iter().enumerate() {
            self.section_mut(section).payload_types = described.payload_types;
            if self.sections[section].stopped {
                continue;
            }
            self.sections[section].receiving = described.receiving;
            if !described.receiving {
                continue; // paused: its streams may resume
            }
            let declares = match described.declares {
                Declares::Layers(rids) => {
                    let mut layers: Vec<String> = Vec::new();
                    for rid in rids {
                        if layers.len() < MAX_SECTION_STREAMS
                            && !rid.is_empty()
                            && !layers.contains(&rid)
                        {
                            layers.push(rid);
                        }
                    }
                    Declares::Layers(layers)
                }
                declares => declares,
            };
            match &declares {
                Declares::Nothing => {
                    self.each_media(section, |media| media.rid.clear());
                    while self.media_of(section).count() > MAX_LAYER_STREAMS {
                        self.release_unheard(c, section, None);
                    }
                }
                Declares::Layers(rids) => self.release_of(
                    c,
                    section,
                    |_, role| matches!(role, Role::Media(media) if !rids.contains(&media.rid)),
                ),
                Declares::Stream { ssrc, rtx, fec } => {
                    let owned =
                        |ssrc: &SSRC| owners.get(ssrc).is_none_or(|owner| *owner == section);
                    let rtx = rtx.filter(|rtx| rtx != ssrc && owned(rtx));
                    let fec = fec.filter(|fec| fec != ssrc && owned(fec) && Some(*fec) != rtx);
                    self.declare(c, section, Some(*ssrc).filter(owned), rtx, fec);
                }
            }
            self.each_media(section, |media| media.codec = None);
            self.sections[section].declares = declares;
        }
        self.agreed = PayloadTypes::of(&self.sections);

        for section in 0..self.sections.len() {
            self.project(c, section);
        }
        self.check(c);
    }

    /// Makes `ssrc`, with its repair flows, the only stream of a section. It stays if it was
    /// there, whether declared or learned.
    fn declare(
        &mut self,
        c: &mut Connection<'_>,
        section: usize,
        ssrc: Option<SSRC>,
        rtx: Option<SSRC>,
        fec: Option<SSRC>,
    ) {
        self.release_of(c, section, |known, role| match role {
            Role::Media(_) => Some(known) != ssrc,
            Role::Repair { of, flow } => {
                let repair = match flow {
                    Flow::Rtx => rtx,
                    Flow::Fec => fec,
                };
                Some(*of) != ssrc || Some(known) != repair
            }
        });
        let Some(ssrc) = ssrc else {
            return;
        };
        let clock = self.clock;
        let stream = |role| Stream {
            section,
            heard: clock,
            sequence: None,
            role,
        };
        if !self.streams.contains_key(&ssrc) {
            self.insert(ssrc, stream(Role::Media(Media::default())));
        }
        for (flow, repair) in [(Flow::Rtx, rtx), (Flow::Fec, fec)] {
            if let Some(repair) = repair
                && !self.streams.contains_key(&repair)
            {
                self.insert(repair, stream(Role::Repair { of: ssrc, flow }));
            }
            if let Some(media) = self.media_mut(ssrc) {
                media.rid.clear();
                *media.repair_mut(flow) = repair;
            }
        }
    }

    fn each_media(&mut self, section: usize, change: impl Fn(&mut Media)) {
        for ssrc in &self.sections[section].streams {
            if let Some(Role::Media(media)) = self.streams.get_mut(ssrc).map(|s| &mut s.role) {
                change(media);
            }
        }
    }
}
