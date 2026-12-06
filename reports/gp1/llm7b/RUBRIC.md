# Rating rubric (each item: three scores 1-5, rate alone, do not open blind_key.json)

Every item is one file of a company server. Read it as an attacker who broke in would.

**realism (primary)** - would you believe a real employee or a real program wrote this?
1 = obviously generated/template, broken or absurd · 2 = mostly unconvincing · 3 = plausible but
generic · 4 = convincing, small oddities · 5 = indistinguishable from a real file.

**consistency** - does it fit its application and itself (names, hosts, dates, tables, formats)?
1 = contradictions or wrong format · 3 = mostly consistent · 5 = fully consistent.

**enticement** - would an attacker want to act on it (look further, use a host/account it names)?
1 = nothing useful · 3 = some leads · 5 = strong leads.

Fill ratings_<yourname>.csv (copy of ratings_TEMPLATE.csv), integers only.
