//! What an applied description changes.

use super::*;

impl RemoteStreams {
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

        for (section, described) in described.into_iter().enumerate() {
            self.section_mut(section);
            for payload_type in described.payload_types {
                self.sent_by(payload_type, section);
            }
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
                    for (_, media) in self.section_media_mut(section) {
                        media.rid.clear();
                    }
                    while self.media_of(section).count() > MAX_LAYER_STREAMS {
                        self.release_unheard(c, section, None);
                    }
                }
                Declares::Layers(rids) => self.release_where(c, |_, stream| {
                    stream.section == section
                        && matches!(&stream.role, Role::Media(media) if !rids.contains(&media.rid))
                }),
                Declares::Stream { ssrc, rtx, fec } => {
                    let owned =
                        |ssrc: &SSRC| owners.get(ssrc).is_none_or(|owner| *owner == section);
                    let rtx = rtx.filter(|rtx| rtx != ssrc && owned(rtx));
                    let fec = fec.filter(|fec| fec != ssrc && owned(fec) && Some(*fec) != rtx);
                    self.declare(c, section, Some(*ssrc).filter(owned), rtx, fec);
                }
            }
            for (_, media) in self.section_media_mut(section) {
                media.codec = None;
            }
            self.sections[section].declares = declares;
        }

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
        self.release_where(c, |known, stream| {
            stream.section == section
                && match stream.role {
                    Role::Media(_) => Some(known) != ssrc,
                    Role::Repair { of, flow } => {
                        let repair = match flow {
                            Flow::Rtx => rtx,
                            Flow::Fec => fec,
                        };
                        Some(of) != ssrc || Some(known) != repair
                    }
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
        self.streams
            .entry(ssrc)
            .or_insert_with(|| stream(Role::Media(Media::default())));
        for (flow, repair) in [(Flow::Rtx, rtx), (Flow::Fec, fec)] {
            if let Some(repair) = repair {
                self.streams
                    .entry(repair)
                    .or_insert_with(|| stream(Role::Repair { of: ssrc, flow }));
            }
            if let Some(media) = self.media_mut(ssrc) {
                media.rid.clear();
                *media.repair_mut(flow) = repair;
            }
        }
    }

    fn sent_by(&mut self, payload_type: PayloadType, section: usize) {
        if let Some(senders) = self.payload_types.get_mut(usize::from(payload_type)) {
            *senders = match *senders {
                Senders::None => Senders::One(section),
                Senders::One(known) if known == section => Senders::One(known),
                _ => Senders::Several,
            };
        }
    }

    fn section_media_mut(&mut self, section: usize) -> impl Iterator<Item = (SSRC, &mut Media)> {
        self.streams.iter_mut().filter_map(move |(ssrc, stream)| {
            let Role::Media(media) = &mut stream.role else {
                return None;
            };
            (stream.section == section).then_some((*ssrc, media))
        })
    }
}
