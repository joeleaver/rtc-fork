//! What an arriving packet changes: a stream is learned, moved or opened.

use super::*;

impl RemoteStreams {
    /// A packet arrived, and the interceptors are to see it next. `negotiated` is whether the
    /// applied descriptions are the latest there are; otherwise the latest offer is open.
    ///
    /// A stream opens with the first packet whose payload type tells its codec, and again after
    /// each description, which may have renamed its track.
    pub(crate) fn arrive(
        &mut self,
        c: &mut Connection<'_>,
        header: &rtp::Header,
        negotiated: bool,
    ) -> Arrival {
        self.clock += 1;
        let Some(stream) = self.streams.get_mut(&header.ssrc) else {
            return self.learn(c, header, negotiated);
        };

        // How far it is behind the newest one; one that is not has wrapped around, or restarted.
        let newest = stream
            .sequence
            .unwrap_or(header.sequence_number.wrapping_sub(1));
        let behind = newest.wrapping_sub(header.sequence_number);
        if !self.sections[stream.section].names_streams()
            && let Some(mid) = name(header, self.names.mid)
            && !is_named(c.transceivers, stream.section, &mid)
        {
            if behind < REORDERED {
                return Arrival::Late;
            }
            let left = stream.section;
            self.release(c, header.ssrc);
            self.project(c, left);
            let arrival = self.learn(c, header, negotiated);
            self.check(c);
            return arrival;
        }

        stream.heard = self.clock;
        if behind >= REORDERED {
            stream.sequence = Some(header.sequence_number);
        }
        match &stream.role {
            Role::Media(media) if media.codec.is_some() => Arrival::Unchanged,
            Role::Media(_) => self.open(c, header.ssrc, header.payload_type),
            Role::Repair {
                flow: Flow::Fec, ..
            } => Arrival::Unchanged,
            // A retransmission is heard, and opens, as the stream it repairs.
            Role::Repair { of, .. } => {
                let (of, section, heard) = (*of, stream.section, stream.heard);
                let Some(repaired) = self.streams.get_mut(&of) else {
                    return Arrival::Unchanged;
                };
                repaired.heard = heard;
                if matches!(&repaired.role, Role::Media(media) if media.codec.is_some()) {
                    return Arrival::Unchanged;
                }
                let codecs = codecs_of(c.transceivers, section);
                match retransmitted_payload_type(codecs, header.payload_type) {
                    Some(payload_type) => self.open(c, of, payload_type),
                    None => Arrival::Unchanged,
                }
            }
        }
    }

    /// Takes the stream of a packet whose SSRC is nobody's yet, if a section is certain to be its.
    pub(super) fn learn(
        &mut self,
        c: &mut Connection<'_>,
        header: &rtp::Header,
        negotiated: bool,
    ) -> Arrival {
        let Some(section) = self.section_for(c.transceivers, header, negotiated) else {
            return Arrival::Unchanged;
        };
        if media_codec(codecs_of(c.transceivers, section), header.payload_type).is_none() {
            return Arrival::Unchanged;
        }
        let rid = match &self.sections[section].declares {
            Declares::Nothing => String::new(),
            Declares::Stream { .. } => return Arrival::Unchanged,
            Declares::Layers(rids) => {
                // A repaired rid names the layer of a repair flow, which is not supported.
                if name(header, self.names.mid).is_none()
                    || name(header, self.names.repaired_rid).is_some()
                {
                    return Arrival::Unchanged;
                }
                let Some(rid) = name(header, self.names.rid)
                    .and_then(|name| rids.iter().find(|rid| rid.as_bytes() == &name[..]))
                else {
                    return Arrival::Unchanged;
                };
                rid.clone()
            }
        };

        let mut streams = 0;
        let mut of_layer = 0;
        for (_, _, media) in self.media_of(section) {
            streams += 1;
            of_layer += usize::from(media.rid == rid);
        }
        if of_layer >= MAX_LAYER_STREAMS {
            self.release_unheard(c, section, Some(&rid));
        } else if streams >= MAX_SECTION_STREAMS {
            self.release_unheard(c, section, None);
        }

        self.ended.retain(|ended| *ended != header.ssrc);
        self.insert(
            header.ssrc,
            Stream {
                section,
                heard: self.clock,
                sequence: Some(header.sequence_number),
                role: Role::Media(Media {
                    rid,
                    ..Default::default()
                }),
            },
        );
        self.open(c, header.ssrc, header.payload_type)
    }

    /// Tells the interceptors, the track and the statistics of a stream, now that a payload type
    /// gives its codec. One that gives none leaves it to a later packet.
    pub(super) fn open(
        &mut self,
        c: &mut Connection<'_>,
        ssrc: SSRC,
        payload_type: PayloadType,
    ) -> Arrival {
        let Some(section) = self.section_of(ssrc) else {
            return Arrival::Unchanged;
        };
        let Some(codec) = media_codec(codecs_of(c.transceivers, section), payload_type).cloned()
        else {
            return Arrival::Unchanged;
        };
        let kind = c.transceivers[section].kind();
        let mid = c.transceivers[section].mid().clone().unwrap_or_default();
        let Some(receiver) = c.transceivers[section].receiver_mut() else {
            return Arrival::Unchanged;
        };
        let parameters = &receiver.get_parameters(c.media_engine).rtp_parameters;
        let Some(media) = self.media_mut(ssrc) else {
            return Arrival::Unchanged;
        };

        let bound = stream_infos(ssrc, media.rtx, media.fec, &codec, parameters);
        for info in &bound {
            c.interceptor.bind_remote_stream(info);
        }
        for info in std::mem::take(&mut media.bound) {
            if !bound.iter().any(|now| now.ssrc == info.ssrc) {
                c.interceptor.unbind_remote_stream(&info);
            }
        }
        media.bound = bound;
        media.codec = Some(codec.rtp_codec);

        // Before the track is announced, so its first packet is counted.
        let track_id = receiver.track().track_id().clone();
        let stats = c.stats.get_or_create_inbound_rtp_streams(
            ssrc, kind, &track_id, &mid, media.rtx, media.fec, section,
        );
        stats.track_identifier.clone_from(&track_id);
        stats.rtx_ssrc = media.rtx;
        stats.fec_ssrc = media.fec;

        let opened = Opened {
            section,
            track_id,
            stream_id: receiver.track().stream_id().to_owned(),
            ssrc,
            rid: (!media.rid.is_empty()).then(|| media.rid.clone()),
        };
        self.project(c, section);
        self.check(c);
        Arrival::Opened(opened)
    }
}
