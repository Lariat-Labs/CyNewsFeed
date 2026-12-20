# Events, trends & briefs

## Events

**Events & trends** groups coverage of the same incident across sources into one event, ranked by number of sources,
severity and recency. Stories join an event when, within 4 days, they:

- share a **CVE** (stories listing more than 3 CVEs don't link others), or a **malware family**, or
- have strongly overlapping headlines from **different sources** (with a size guard against chaining).

Multi-topic items such as podcast episodes and weekly roundups attach to their single best-matching event and never
bridge unrelated events. Expand an event for its timeline, or click **Brief me on this event** to have the agent
reconcile what the sources say.

Stories that don't belong to an event are listed under **Also happening**, most urgent first (at most 4 per source).
Both lists can be searched and filtered by severity, place, sector and topic.

## Trends

**Rising** compares mentions in the recent window with the preceding baseline (3× as long). Entities not seen in the
baseline are marked **NEW**. Broad labels (topics, big vendors) are down-weighted, so specific CVEs, actors and malware
rank ahead of them within the ranking, and kinds alternate so CVEs don't crowd out the rest. Right after installation
there is no baseline, so NEW labels are hidden until enough history exists.

The **Trends** tab lists the most-mentioned topics, names, actors, malware, vendors, products and CVEs, rising or not.
The **World** tab groups the latest stories by country and sector. Click any entry for every story behind it.

Topics, places, sectors, vendors, well-known actors and malware, and recurring names are matched from story text, so
they work without AI summaries. Word lists live in `backend/internal/analysis/derive.go`. AI summaries add more actors,
malware and products. A place means it was mentioned, not necessarily that it was the target.

## Daily digest

**Digests & briefs → Daily digest**: a briefing of the last 24 hours, posted to Slack on schedule.

- Scheduled digests are a ranked headline list unless **Settings → AI usage → AI-written scheduled digest** is on.
- **Generate now** always uses AI (one call with the digest model).

## Weekly executive brief

**Digests & briefs → Weekly brief → Generate** writes a leadership-ready brief for the last 7 days: title, executive
summary, 3–5 key risks with recommendations, 5–8 top events (linked to source stories), metrics commentary and
next-week priorities.

- Export as **Markdown**, or **PDF** via the print button.
- One call with the digest model, about $0.10 on Opus. Regenerating in the same ISO week overwrites that week's brief.
