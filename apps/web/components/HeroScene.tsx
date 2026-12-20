import { CheckIcon, LedgerIcon, LockIcon, ShieldIcon } from './Icons';

const rows = [
  { label: 'SPF', status: 'Pass', value: '100%', bar: 'bg-gradient-to-r from-emerald-400 to-teal-500', text: 'text-emerald-700' },
  { label: 'DKIM', status: 'Review', value: '62%', bar: 'bg-gradient-to-r from-amber-300 to-orange-400', text: 'text-amber-700' },
  { label: 'DMARC', status: 'Pass', value: '100%', bar: 'bg-gradient-to-r from-emerald-400 to-teal-500', text: 'text-emerald-700' },
  { label: 'MTA-STS', status: 'Pass', value: '100%', bar: 'bg-gradient-to-r from-sky-400 to-cyan-500', text: 'text-sky-700' },
];

export default function HeroScene() {
  return (
    <div className="hero-stage" aria-hidden="true">
      <div className="hero-glow" />
      <div className="hero-orbit hero-orbit-one" />
      <div className="hero-orbit hero-orbit-two" />
      <div className="hero-dot hero-dot-a" />
      <div className="hero-dot hero-dot-b" />
      <div className="hero-dot hero-dot-c" />

      <div className="hero-scene">
        <div className="hero-pane hero-pane-back" />
        <div className="hero-pane hero-pane-mid" />

        <div className="hero-card-main">
          <div className="flex items-start justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <span className="hero-mini-logo">V</span>
              <div>
                <p className="text-[10px] font-extrabold uppercase tracking-[0.16em] text-slate-500">Sample snapshot</p>
                <p className="text-[15px] font-extrabold tracking-tight text-slate-900">example.com</p>
              </div>
            </div>
            <span className="status-pill">
              <span className="status-dot" />
              Sealed
            </span>
          </div>

          <div className="mt-5 flex items-center gap-5">
            <div className="score-ring">
              <div className="score-ring-inner">
                <span className="score-num">92</span>
                <span className="score-den">/100</span>
              </div>
            </div>
            <div className="min-w-0">
              <p className="text-[10px] font-extrabold uppercase tracking-[0.16em] text-slate-500">Email posture</p>
              <p className="mt-1 text-2xl font-extrabold tracking-tight text-slate-900">Grade A</p>
              <p className="mt-1 text-[11px] font-medium text-slate-500">Public records only · 1 item to review</p>
              <div className="mt-2.5 flex flex-wrap gap-1.5">
                <span className="chip chip-mint">Module M1</span>
                <span className="chip chip-sky">Rules 2026.12.1</span>
              </div>
            </div>
          </div>

          <div className="mt-6 space-y-3">
            {rows.map((row) => (
              <div key={row.label} className="flex items-center gap-3">
                <span className="w-16 shrink-0 text-[10px] font-extrabold uppercase tracking-wider text-slate-500">
                  {row.label}
                </span>
                <span className="h-2 flex-1 overflow-hidden rounded-full bg-slate-200/80 shadow-[inset_0_1px_2px_rgba(15,23,42,0.12)]">
                  <span className={`block h-full rounded-full ${row.bar}`} style={{ width: row.value }} />
                </span>
                <span className={`w-12 shrink-0 text-right text-[10px] font-extrabold ${row.text}`}>{row.status}</span>
              </div>
            ))}
          </div>

          <div className="ledger-strip mt-5">
            <span className="ledger-icon">
              <LedgerIcon className="h-4 w-4" />
            </span>
            <div className="min-w-0 flex-1">
              <p className="text-[11px] font-extrabold text-slate-800">Evidence ledger</p>
              <p className="truncate font-mono text-[10px] text-slate-500">a91f4c2e…7c02</p>
            </div>
            <span className="chip chip-sky">248 entries</span>
          </div>
        </div>

        <div className="hero-float hero-float-a">
          <span className="float-icon float-icon-green">
            <ShieldIcon className="h-5 w-5" />
          </span>
          <div>
            <p className="text-xs font-extrabold text-slate-900">Ledger sealed</p>
            <p className="mt-0.5 text-[10px] font-semibold text-slate-500">SHA-256 verified</p>
          </div>
        </div>

        <div className="hero-float hero-float-b">
          <span className="float-icon float-icon-sky">
            <CheckIcon className="h-5 w-5" />
          </span>
          <div>
            <p className="text-xs font-extrabold text-slate-900">DMARC aligned</p>
            <p className="mt-0.5 text-[10px] font-semibold text-slate-500">p=reject observed</p>
          </div>
        </div>

        <div className="hero-float hero-float-c">
          <span className="float-icon float-icon-violet">
            <LockIcon className="h-5 w-5" />
          </span>
          <div>
            <p className="text-xs font-extrabold text-slate-900">Passive only</p>
            <p className="mt-0.5 text-[10px] font-semibold text-slate-500">0 intrusive probes</p>
          </div>
        </div>
      </div>
    </div>
  );
}
