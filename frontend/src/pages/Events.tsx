import { useMemo, useState, type ReactNode } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { ChevronRight, Globe2, Layers, Search, Sparkles, TrendingUp } from "lucide-react";
import { intelApi, SEVERITIES, type EventItem, type NewsEvent, type Trend, type TrendReport } from "../api";
import { useAsk } from "../components/Highlight";
import { KIND_LABEL, Sparkline, TrendChange, TrendList } from "../components/Viz";
import { Chip, Empty, ErrorBox, Modal, PageHeader, Segmented, Spinner, StripHolder } from "../components/ui";
import { cn, sevDot, timeAgo, topicLabel } from "../util";

type View = "events" | "trends" | "world";
type Open = (t: Pick<Trend, "kind" | "name">) => void;

const trendLabel = (t: Pick<Trend, "kind" | "name">) => (t.kind === "topic" ? topicLabel(t.name) : t.name);

const GROUPS: { kind: string; title: string; hint: string }[] = [
  { kind: "topic", title: "Topics", hint: "Themes across all coverage" },
  { kind: "name", title: "Names in the news", hint: "Organisations, people and tools named by two or more sources" },
  { kind: "actor", title: "Threat actors", hint: "Named groups and spyware vendors" },
  { kind: "malware", title: "Malware & tools", hint: "Families named in coverage" },
  { kind: "vendor", title: "Vendors & platforms", hint: "Whose technology is being discussed" },
  { kind: "product", title: "Products", hint: "Affected products" },
  { kind: "cve", title: "Vulnerabilities", hint: "Most-mentioned CVEs" },
  { kind: "attack", title: "ATT&CK techniques", hint: "Techniques described in stories" },
  { kind: "owasp", title: "OWASP LLM risks", hint: "AI application risks" },
];

export default function Events() {
  const [params, setParams] = useSearchParams();
  const view = (["trends", "world"].includes(params.get("view") ?? "") ? params.get("view") : "events") as View;
  const days = [1, 3, 7, 14, 30].includes(Number(params.get("days"))) ? Number(params.get("days")) : 7;
  const set = (patch: Record<string, string | null>) =>
    setParams(
      (p) => {
        const n = new URLSearchParams(p);
        for (const [k, v] of Object.entries(patch)) {
          if (v) n.set(k, v);
          else n.delete(k);
        }
        return n;
      },
      { replace: true },
    );
  const trends = useQuery({ queryKey: ["trends", days, "explore"], queryFn: () => intelApi.trends(days, true) });
  const d = trends.data;
  const baselineThin = !!d && new Date(d.oldest).getTime() > Date.now() - (d.recentDays + d.baselineDays) * 86400e3 * 0.8;
  const open: Open = (t) => set({ kind: t.kind, name: t.name });
  const kind = params.get("kind");
  const name = params.get("name");

  return (
    <div className="mx-auto max-w-7xl p-4 md:p-6">
      <PageHeader
        title="Events & trends"
        subtitle="What's happening, what's rising, and where in the world"
        actions={
          <>
            <Segmented<View>
              value={view}
              onChange={(v) => set({ view: v })}
              options={[
                { value: "events", label: "Events" },
                { value: "trends", label: "Trends" },
                { value: "world", label: "World" },
              ]}
            />
            <Segmented
              value={days}
              onChange={(v) => set({ days: String(v) })}
              options={[
                { value: 1, label: "24h" },
                { value: 3, label: "3d" },
                { value: 7, label: "7d" },
                { value: 14, label: "14d" },
                { value: 30, label: "30d" },
              ]}
            />
          </>
        }
      />
      {view === "events" ? (
        <EventsView days={days} trends={d} baselineThin={baselineThin} trendsError={trends.error} />
      ) : trends.error ? (
        <ErrorBox error={trends.error} />
      ) : !d ? (
        <Spinner />
      ) : view === "trends" ? (
        <TrendsView data={d} baselineThin={baselineThin} open={open} />
      ) : (
        <WorldView groups={d.groups ?? {}} showNew={!baselineThin} open={open} />
      )}
      {kind && name && <TrendStories kind={kind} name={name} days={days} onClose={() => set({ kind: null, name: null })} />}
    </div>
  );
}

// ---------------- Events ----------------

function EventsView({ days, trends, baselineThin, trendsError }: { days: number; trends?: TrendReport; baselineThin: boolean; trendsError: unknown }) {
  const events = useQuery({ queryKey: ["events", days], queryFn: () => intelApi.events(days) });
  const [q, setQ] = useState("");
  const [severity, setSeverity] = useState("");
  const [region, setRegion] = useState("");
  const [sector, setSector] = useState("");
  const [topic, setTopic] = useState("");
  const [shown, setShown] = useState(20);

  const all = useMemo(() => [...(events.data?.events ?? []), ...(events.data?.singles ?? [])], [events.data]);
  const options = (pick: (e: NewsEvent) => string[] | undefined, current: string) =>
    [...new Set([...all.flatMap((e) => pick(e) ?? []), ...(current ? [current] : [])])].sort();
  const match = (e: NewsEvent) => {
    if (severity && SEVERITIES.indexOf(e.severity) > SEVERITIES.findIndex((s) => s === severity)) return false;
    if (region && !e.regions?.includes(region)) return false;
    if (sector && !e.sectors?.includes(sector)) return false;
    if (topic && !e.topics?.includes(topic)) return false;
    if (!q.trim()) return true;
    const hay = [
      ...e.items.flatMap((i) => [i.title, i.tldr, i.source]),
      ...[e.cves, e.actors, e.malware, e.products, e.topics, e.regions, e.sectors].flatMap((x) => x ?? []),
    ].join(" ").toLowerCase();
    return q.toLowerCase().trim().split(/\s+/).every((w) => hay.includes(w));
  };
  const multi = (events.data?.events ?? []).filter(match);
  const singles = (events.data?.singles ?? []).filter(match);
  const filtered = !!(q || severity || region || sector || topic);

  return (
    <div className="grid gap-5 lg:grid-cols-[minmax(0,1fr)_380px]">
      <div className="min-w-0 space-y-1.5">
        <div className="flex flex-wrap items-center gap-2 pb-1">
          <div className="relative min-w-48 flex-1">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 size-4 -translate-y-1/2 text-muted" />
            <input className="input py-1.5 pl-8" placeholder="Search events…" aria-label="Search events" value={q} onChange={(e) => setQ(e.target.value)} />
          </div>
          <Select label="Any severity" value={severity} onChange={setSeverity} options={SEVERITIES.filter((s) => s !== "info")} format={(s) => `${s[0].toUpperCase()}${s.slice(1)}+`} />
          <Select label="All places" value={region} onChange={setRegion} options={options((e) => e.regions, region)} />
          <Select label="All sectors" value={sector} onChange={setSector} options={options((e) => e.sectors, sector)} />
          <Select label="All topics" value={topic} onChange={setTopic} options={options((e) => e.topics, topic)} format={topicLabel} />
          {filtered && (
            <button
              className="text-xs text-muted hover:text-ink"
              onClick={() => {
                setQ("");
                setSeverity("");
                setRegion("");
                setSector("");
                setTopic("");
              }}
            >
              Clear
            </button>
          )}
        </div>
        <ErrorBox error={events.error} />
        {events.isLoading ? (
          <Spinner />
        ) : events.data && !multi.length && !singles.length ? (
          <div className="card">
            <Empty icon={<Layers className="size-8" />} title={filtered ? "No events match these filters" : "No stories in this period"}>
              {filtered ? "Clear a filter or pick a longer period." : "Pick a longer period, or refresh your sources."}
            </Empty>
          </div>
        ) : (
          <>
            {multi.length > 0 && <SectionTitle title="Covered by several stories" count={multi.length} />}
            {multi.map((e) => (
              <EventCard key={e.id} e={e} />
            ))}
            {singles.length > 0 && <SectionTitle title="Also happening" count={singles.length} hint="Single stories, most urgent first" />}
            {singles.slice(0, shown).map((e) => (
              <EventCard key={e.id} e={e} />
            ))}
            {singles.length > shown && (
              <button className="btn-ghost w-full" onClick={() => setShown((n) => n + 20)}>
                Show more ({singles.length - shown} remaining)
              </button>
            )}
          </>
        )}
      </div>
      <aside>
        <div className="card p-4">
          <h2 className="mb-1 flex items-center gap-1.5 text-sm font-semibold">
            <TrendingUp className="size-4 text-accent" /> Rising
          </h2>
          <BaselineNote days={days} thin={baselineThin} />
          {trendsError ? <ErrorBox error={trendsError} /> : trends ? <TrendList trends={trends.rising} days={days} limit={25} showNew={!baselineThin} /> : <Spinner />}
        </div>
      </aside>
    </div>
  );
}

function Select({ label, value, onChange, options, format = (s) => s }: { label: string; value: string; onChange: (v: string) => void; options: string[]; format?: (s: string) => string }) {
  return (
    <select className="input w-auto max-w-40 py-1.5 text-xs" aria-label={label} value={value} onChange={(e) => onChange(e.target.value)}>
      <option value="">{label}</option>
      {options.map((o) => (
        <option key={o} value={o}>
          {format(o)}
        </option>
      ))}
    </select>
  );
}

function SectionTitle({ title, count, hint }: { title: string; count: number; hint?: string }) {
  return (
    <h2 className="flex items-baseline gap-2 pb-1 pt-3 text-base font-bold">
      {title} <span className="text-xs font-normal tabular-nums text-muted">{count}</span>
      {hint && <span className="text-xs font-normal text-muted">{hint}</span>}
    </h2>
  );
}

function BaselineNote({ days, thin }: { days: number; thin: boolean }) {
  return (
    <p className="mb-3 text-xs text-muted">
      {thin
        ? "Not enough history yet to say what's new, so this mostly reflects how often things are mentioned."
        : `Last ${days === 1 ? "24 hours" : `${days} days`} vs the previous ${days * 3} days.`}
    </p>
  );
}

// ---------------- Trends ----------------

function TrendsView({ data, baselineThin, open }: { data: TrendReport; baselineThin: boolean; open: Open }) {
  const groups = GROUPS.filter((g) => data.groups?.[g.kind]?.length);
  if (!groups.length) return <Empty icon={<TrendingUp className="size-8" />} title="No trends in this period" />;
  return (
    <>
      <BaselineNote days={data.recentDays} thin={baselineThin} />
      <div className="grid items-start gap-4 md:grid-cols-2 xl:grid-cols-3">
        {groups.map((g) => (
          <TrendCard key={g.kind} title={g.title} hint={g.hint} trends={data.groups![g.kind]} showNew={!baselineThin} open={open} />
        ))}
      </div>
    </>
  );
}

function TrendCard({ title, hint, trends, showNew, open }: { title: string; hint: string; trends: Trend[]; showNew: boolean; open: Open }) {
  const [all, setAll] = useState(false);
  const max = Math.max(1, ...trends.map((t) => t.recent));
  return (
    <section className="card p-4">
      <h2 className="text-sm font-semibold">{title}</h2>
      <p className="mb-2 text-xs text-muted">{hint}</p>
      <ul>
        {(all ? trends : trends.slice(0, 10)).map((t) => (
          <li key={t.name}>
            <button
              className="group relative flex w-full items-center gap-2 rounded px-1.5 py-1 text-left text-sm hover:bg-hover"
              onClick={() => open(t)}
              title={`${t.recent} stories, ${t.baseline} in the baseline`}
            >
              <span className="absolute inset-y-0.5 left-0 rounded bg-accent/10" style={{ width: `${(t.recent / max) * 100}%` }} aria-hidden />
              <span className="relative min-w-0 flex-1 truncate text-ink-2 group-hover:text-accent">{trendLabel(t)}</span>
              <Sparkline values={t.daily} className="relative" />
              <TrendChange t={t} showNew={showNew} />
              <span className="relative w-6 shrink-0 text-right text-xs tabular-nums text-muted">{t.recent}</span>
            </button>
          </li>
        ))}
      </ul>
      {trends.length > 10 && (
        <button className="mt-2 text-xs text-muted hover:text-accent" onClick={() => setAll((v) => !v)}>
          {all ? "Show fewer" : `Show all ${trends.length}`}
        </button>
      )}
    </section>
  );
}

// ---------------- World ----------------

function WorldView({ groups, showNew, open }: { groups: Record<string, Trend[]>; showNew: boolean; open: Open }) {
  const regions = groups.region ?? [];
  const sectors = groups.sector ?? [];
  if (!regions.length && !sectors.length)
    return (
      <Empty icon={<Globe2 className="size-8" />} title="No places mentioned in this period">
        Pick a longer period to see coverage by country and sector.
      </Empty>
    );
  return (
    <div className="space-y-6">
      <PlaceGrid title="By country" items={regions} showNew={showNew} open={open} />
      <PlaceGrid title="By sector" items={sectors} showNew={showNew} open={open} />
    </div>
  );
}

function PlaceGrid({ title, items, showNew, open }: { title: string; items: Trend[]; showNew: boolean; open: Open }) {
  if (!items.length) return null;
  return (
    <section className="space-y-3">
      <SectionTitle title={title} count={items.length} />
      <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
        {items.map((t) => (
          <div key={t.name} className="card flex flex-col p-4">
            <div className="mb-2 flex items-center gap-2">
              <h3 className="min-w-0 flex-1 truncate font-bold">{t.name}</h3>
              <Sparkline values={t.daily} />
              <TrendChange t={t} showNew={showNew} />
            </div>
            <ul className="flex-1 space-y-1.5">
              {(t.top ?? []).map((s) => (
                <li key={s.id} className="flex gap-2 text-sm">
                  <span className={cn("mt-1 h-3.5 w-1.5 shrink-0", sevDot[s.severity])} title={`Severity: ${s.severity}`} />
                  <span className="min-w-0">
                    <Link to={`/?item=${s.id}&days=30`} className="line-clamp-2 text-ink-2 hover:text-accent">
                      {s.title}
                    </Link>
                    <span className="text-xs text-muted">
                      {s.source} · {timeAgo(s.published)}
                    </span>
                  </span>
                </li>
              ))}
            </ul>
            <button className="mt-3 self-start text-xs text-muted hover:text-accent" onClick={() => open(t)}>
              {t.recent > (t.top?.length ?? 0) ? `See all ${t.recent} stories` : "Details"}
            </button>
          </div>
        ))}
      </div>
    </section>
  );
}

// ---------------- Shared ----------------

function TrendStories({ kind, name, days, onClose }: { kind: string; name: string; days: number; onClose: () => void }) {
  const ask = useAsk();
  const r = useQuery({ queryKey: ["trend-stories", kind, name, days], queryFn: () => intelApi.trendStories(kind, name, days) });
  const stories = r.data?.stories ?? [];
  const label = trendLabel({ kind, name });
  return (
    <Modal open wide onClose={onClose} title={`${KIND_LABEL[kind] ?? kind}: ${label}`}>
      <ErrorBox error={r.error} />
      {r.isLoading ? (
        <Spinner />
      ) : r.data && !stories.length ? (
        <p className="text-sm text-muted">No stories mention this in the selected period.</p>
      ) : (
        stories.length > 0 && (
          <>
            <div className="mb-3 flex items-center justify-between gap-3">
              <p className="text-sm text-muted">
                {stories.length} {stories.length === 1 ? "story" : "stories"} in the last {days === 1 ? "24 hours" : `${days} days`}
              </p>
              <button
                className="btn-ghost py-1 text-xs"
                disabled={ask.isPending}
                onClick={() =>
                  ask.mutate({
                    text: `What is happening with "${label}" over the last ${days} days? Relevant story ids: ${stories.slice(0, 25).map((s) => s.id).join(", ")}. Summarise the main developments, how they connect, and what to watch next.`,
                  })
                }
              >
                <Sparkles className="size-3.5" /> Explain this trend
              </button>
            </div>
            <div className="scroll-thin max-h-[65vh] overflow-y-auto">
              <StoryList stories={stories} />
            </div>
          </>
        )
      )}
    </Modal>
  );
}

function StoryList({ stories }: { stories: EventItem[] }): ReactNode {
  return (
    <ol className="space-y-2.5">
      {stories.map((it) => (
        <li key={it.id} className="flex gap-2 text-sm">
          <span className="w-16 shrink-0 text-xs text-muted">{new Date(it.published).toLocaleDateString(undefined, { month: "short", day: "numeric" })}</span>
          <div className="min-w-0">
            <Link to={`/?item=${it.id}&days=30`} className="font-medium text-ink hover:text-accent">
              {it.title}
            </Link>
            <span className="text-xs text-muted"> · {it.source}</span>
            {it.tldr && <p className="line-clamp-2 text-xs text-ink-2">{it.tldr}</p>}
          </div>
        </li>
      ))}
    </ol>
  );
}

function EventCard({ e }: { e: NewsEvent }) {
  const [open, setOpen] = useState(false);
  const ask = useAsk();
  const single = e.stories === 1;
  const context = [...(e.regions ?? []), ...(e.sectors ?? []), ...(e.topics ?? []).map(topicLabel)];
  const ents = [...(e.cves ?? []), ...(e.actors ?? []), ...(e.malware ?? []), ...(e.products ?? [])].slice(0, 8);
  return (
    <div className="card overflow-hidden">
      <button aria-expanded={open} className="flex w-full items-stretch text-left hover:bg-hover" onClick={() => setOpen((o) => !o)}>
        <StripHolder severity={e.severity} when={timeAgo(e.lastSeen)} />
        <div className="min-w-0 flex-1 px-4 py-3">
          <div className="flex flex-wrap items-center gap-x-2 text-xs text-muted">
            <span className="font-medium text-ink-2">
              {single ? e.items[0].source : `${e.sources} source${e.sources === 1 ? "" : "s"} · ${e.stories} stories`}
            </span>
            {!single && <span>first seen {timeAgo(e.firstSeen)}</span>}
          </div>
          <h3 className="mt-0.5 text-[15px] font-bold leading-snug">{e.title}</h3>
          {context.length > 0 && <p className="mt-0.5 text-xs text-muted">{context.join(" · ")}</p>}
          {ents.length > 0 && (
            <div className="mt-1.5 flex flex-wrap gap-1">
              {ents.map((x) => (
                <Chip key={x} kind={x.startsWith("CVE-") ? "cve" : "default"}>
                  {x}
                </Chip>
              ))}
            </div>
          )}
        </div>
        <ChevronRight className={cn("mr-4 mt-3.5 size-4 shrink-0 text-muted transition", open && "rotate-90")} />
      </button>
      {open && (
        <div className="bg-panel-2 py-4 pl-[92px] pr-4">
          <StoryList stories={e.items} />
          <button
            className="btn-ghost mt-3 py-1 text-xs"
            disabled={ask.isPending}
            onClick={() =>
              ask.mutate({
                text: single
                  ? `Brief me on this story: "${e.title}" (story id ${e.items[0].id}). Check for related coverage, explain the background, and list what we should do.`
                  : `Brief me on this multi-source event: "${e.title}". Story ids: ${e.items.map((i) => i.id).join(", ")}. Reconcile what the sources agree and disagree on, give a timeline, and list what we should do.`,
              })
            }
          >
            <Sparkles className="size-3.5" /> Brief me on this {single ? "story" : "event"}
          </button>
        </div>
      )}
    </div>
  );
}
