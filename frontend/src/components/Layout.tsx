import { useEffect, useState } from "react";
import { NavLink, Outlet } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Activity, BellRing, BrainCircuit, Fingerprint, Layers, LayoutDashboard, Menu, MessageSquareText, Moon, Newspaper, RefreshCw, Rss, ScrollText, Settings, Sun, X } from "lucide-react";
import { api } from "../api";
import { cn, fmtUSD, timeAgo } from "../util";

const navGroups = [
  {
    label: "Monitor",
    items: [
      { to: "/", label: "Feed", icon: Newspaper, end: true },
      { to: "/events", label: "Events & trends", icon: Layers },
      { to: "/dashboard", label: "Dashboard", icon: LayoutDashboard },
      { to: "/digests", label: "Digests & briefs", icon: ScrollText },
    ],
  },
  {
    label: "Investigate",
    items: [
      { to: "/chat", label: "Ask the agent", icon: MessageSquareText },
      { to: "/iocs", label: "IOCs", icon: Fingerprint },
      { to: "/ai-security", label: "AI security", icon: BrainCircuit },
    ],
  },
  {
    label: "Configure",
    items: [
      { to: "/rules", label: "Alert rules", icon: BellRing },
      { to: "/sources", label: "Sources", icon: Rss },
      { to: "/activity", label: "Activity", icon: Activity },
      { to: "/settings", label: "Settings", icon: Settings },
    ],
  },
];

function useTheme() {
  const [theme, setTheme] = useState<"dark" | "light">(() => {
    try {
      return (localStorage.getItem("theme") as "dark" | "light") || "dark";
    } catch {
      return "dark";
    }
  });
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try {
      localStorage.setItem("theme", theme);
    } catch {
      /* storage unavailable */
    }
  }, [theme]);
  return [theme, setTheme] as const;
}

export default function Layout() {
  const [theme, setTheme] = useTheme();
  const [open, setOpen] = useState(false);
  const qc = useQueryClient();
  const cfg = useQuery({ queryKey: ["config"], queryFn: api.config, staleTime: Infinity });
  const me = useQuery({ queryKey: ["me"], queryFn: api.me, staleTime: Infinity });
  const runs = useQuery({
    queryKey: ["runs"],
    queryFn: api.runs,
    refetchInterval: (q) => (q.state.data?.running ? 3000 : 60000),
  });
  const usage = useQuery({ queryKey: ["usage", 30], queryFn: () => api.usage(30), refetchInterval: 60_000 });
  const running = runs.data?.running ?? false;
  const lastAgg = runs.data?.runs.find((r) => r.kind === "aggregate" && r.status !== "running");

  // When a run finishes, refresh everything.
  const [wasRunning, setWasRunning] = useState(false);
  useEffect(() => {
    if (wasRunning && !running) qc.invalidateQueries();
    setWasRunning(running);
  }, [running, wasRunning, qc]);

  const runNow = useMutation({
    mutationFn: api.runNow,
    onSuccess: () => setTimeout(() => qc.invalidateQueries({ queryKey: ["runs"] }), 500),
  });

  const link = ({ isActive }: { isActive: boolean }) =>
    cn(
      "flex shrink-0 items-center gap-2.5 whitespace-nowrap rounded-sm px-3 py-2 text-sm transition lg:px-2.5 lg:py-1.5 lg:text-[13px]",
      isActive ? "bg-ink text-bg" : "text-ink-2 hover:bg-hover hover:text-ink",
    );

  const status = (
    <>
      <span>Last run {lastAgg ? timeAgo(lastAgg.finished ?? lastAgg.started) : "never"}</span>
      {cfg.data && (
        <span title={`Model: ${cfg.data.aiModel}`}>AI {cfg.data.aiProvider === "none" ? "off" : cfg.data.aiModel}</span>
      )}
      {cfg.data && <span>Slack {cfg.data.slack ? "connected" : "not configured"}</span>}
      {usage.data && (
        <NavLink to="/settings" className="hover:text-accent" title="AI spend (estimated)" onClick={() => setOpen(false)}>
          AI spend {fmtUSD(usage.data.today.costUsd)} today, {fmtUSD(usage.data.total.costUsd)} in 30d
        </NavLink>
      )}
      {cfg.data?.version && (
        <a
          href={cfg.data.version.startsWith("v") ? `https://github.com/Lariat-Labs/CyNewsFeed/releases/tag/${cfg.data.version}` : "https://github.com/Lariat-Labs/CyNewsFeed"}
          target="_blank"
          rel="noreferrer"
          className="hover:text-accent"
          title="Release notes"
        >
          {cfg.data.version}
        </a>
      )}
      <span className="max-w-40 truncate" title={me.data?.name}>
        {me.data?.name ?? ""}
      </span>
    </>
  );

  return (
    <div className="flex h-full flex-col">
      <header className="shrink-0 border-b border-line">
        <div className="flex items-center gap-3 px-4 py-2.5">
          <button onClick={() => setOpen(true)} aria-label="Open menu" className="p-1 text-ink-2 lg:hidden">
            <Menu className="size-5" />
          </button>
          <NavLink to="/" className="flex items-center gap-2.5">
            <img src="/favicon.svg" alt="" className="size-7" />
            <span className="text-lg font-bold leading-none">CyNewsFeed</span>
          </NavLink>
          <div className="ml-auto hidden items-center gap-5 text-xs text-muted lg:flex">{status}</div>
          <button className="btn-ghost ml-auto lg:ml-2" disabled={running || runNow.isPending} onClick={() => runNow.mutate()}>
            <RefreshCw className={cn("size-3.5", running && "animate-spin")} />
            {running ? "Refreshing…" : "Refresh now"}
          </button>
          <button className="rounded p-1.5 text-ink-2 hover:bg-hover hover:text-ink" onClick={() => setTheme(theme === "dark" ? "light" : "dark")} aria-label="Toggle theme">
            {theme === "dark" ? <Sun className="size-4" /> : <Moon className="size-4" />}
          </button>
        </div>
        <nav className="scroll-thin hidden items-center overflow-x-auto px-3 pb-2 lg:flex" aria-label="Main">
          {navGroups.map((g, i) => (
            <div key={g.label} role="group" aria-label={g.label} className={cn("flex items-center gap-0.5", i > 0 && "ml-2 border-l border-line pl-2")}>
              {g.items.map(({ to, label, end }) => (
                <NavLink key={to} to={to} end={end} className={link}>
                  {label}
                </NavLink>
              ))}
            </div>
          ))}
        </nav>
      </header>
      {open && (
        <div className="fixed inset-0 z-40 lg:hidden" onClick={() => setOpen(false)}>
          <div className="absolute inset-0 bg-black/60" />
          <aside className="absolute inset-y-0 left-0 flex w-72 flex-col overflow-y-auto bg-panel p-3" onClick={(e) => e.stopPropagation()}>
            <button className="self-end p-1.5 text-ink-2" onClick={() => setOpen(false)} aria-label="Close menu">
              <X className="size-5" />
            </button>
            <nav className="flex-1 space-y-4" aria-label="Main">
              {navGroups.map((g) => (
                <div key={g.label}>
                  <div className="px-3 pb-1 text-xs text-muted">{g.label}</div>
                  {g.items.map(({ to, label, icon: Icon, end }) => (
                    <NavLink key={to} to={to} end={end} onClick={() => setOpen(false)} className={link}>
                      <Icon className="size-4" />
                      {label}
                    </NavLink>
                  ))}
                </div>
              ))}
            </nav>
            <div className="mt-4 flex flex-col gap-1 border-t border-line p-3 text-xs text-muted">{status}</div>
          </aside>
        </div>
      )}
      <main className="scroll-thin min-h-0 min-w-0 flex-1 overflow-y-auto">
        <Outlet />
      </main>
    </div>
  );
}
