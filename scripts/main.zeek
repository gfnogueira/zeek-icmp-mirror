##! Flags ICMP echo replies that are not a copy of the request they answer.
##!
##! A real echo reply mirrors the request payload. A tunnel that sends a small
##! request and gets a large reply back breaks that rule.

@load base/frameworks/notice

module IcmpMirror;

export {
	redef enum Notice::Type += {
		## An echo reply carried a different payload than its request.
		Reply_Differs,
	};

	## How long to keep a request while waiting for its reply.
	const wait_time = 10sec &redef;

	## Ignore pairs where both payloads are shorter than this many bytes.
	const min_len = 0 &redef;
}

# Keyed by requester, responder, id and seq.
global pending: table[addr, addr, count, count] of string &create_expire=wait_time;

event icmp_echo_request(c: connection, info: icmp_info, id: count, seq: count, payload: string)
	{
	pending[c$id$orig_h, c$id$resp_h, id, seq] = payload;
	}

event icmp_echo_reply(c: connection, info: icmp_info, id: count, seq: count, payload: string)
	{
	local o = c$id$orig_h;
	local r = c$id$resp_h;

	if ( [o, r, id, seq] !in pending )
		return;

	local sent = pending[o, r, id, seq];
	delete pending[o, r, id, seq];

	if ( |sent| < min_len && |payload| < min_len )
		return;

	if ( sent != payload )
		NOTICE([$note=Reply_Differs,
		        $conn=c,
		        $msg=fmt("echo reply differs from request (request %d bytes, reply %d bytes)",
		                 |sent|, |payload|),
		        $identifier=cat(o, r)]);
	}
