
module ACDFProbe;

export {
	redef enum Log::ID += { LOG };

	const watched: set[port] = { 3306/tcp, 5432/tcp, 6379/tcp, 8080/tcp,
	                             3307/tcp, 3308/tcp, 8000/tcp, 8081/tcp, 8888/tcp } &redef;

	type Info: record {
		ts:    time    &log;
		uid:   string  &log;
		id:    conn_id &log;
		stage: string  &log;
	};
}

event zeek_init() &priority=5
	{
	Log::create_stream(ACDFProbe::LOG, [$columns=Info, $path="probe_fast"]);
	}

event new_connection(c: connection)
	{
	if ( c$id$resp_p in watched )
		Log::write(ACDFProbe::LOG, [$ts=network_time(), $uid=c$uid, $id=c$id, $stage="syn"]);
	}

event connection_first_ACK(c: connection)
	{
	if ( c$id$resp_p in watched )
		Log::write(ACDFProbe::LOG, [$ts=network_time(), $uid=c$uid, $id=c$id, $stage="established"]);
	}
