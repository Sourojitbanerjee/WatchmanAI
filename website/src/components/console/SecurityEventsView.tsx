import { useMemo, useState } from 'react';
import { ArrowUpDown, Rows2, Rows3, Search, X } from 'lucide-react';
import { CONSOLE_EVENTS } from '../../data/consoleData';
import type { ConsoleVerdict } from '../../data/consoleData';
import { cn } from '../../lib/cn';
import { CodeBlock, VerdictBadge } from '../ui';
import styles from './ConsoleViews.module.css';

interface SecurityEventsViewProps {
  initialEventId?: string | undefined;
  initialVerdict?: ConsoleVerdict | undefined;
}

type SortKey = 'seq' | 'operation' | 'verdict' | 'transport' | 'reasonCode';

const VERDICT_FILTERS: readonly ('ALL' | ConsoleVerdict)[] = [
  'ALL',
  'ALLOW',
  'WARN',
  'BLOCK',
  'REQUIRE_APPROVAL',
  'CONTAIN',
  'KILL_SWITCH',
];

export function SecurityEventsView({
  initialEventId,
  initialVerdict,
}: SecurityEventsViewProps) {
  const [search, setSearch] = useState('');
  const [verdictFilter, setVerdictFilter] = useState<'ALL' | ConsoleVerdict>(
    initialVerdict ?? 'ALL',
  );
  const [transportFilter, setTransportFilter] = useState('ALL');
  const [sortKey, setSortKey] = useState<SortKey>('seq');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('asc');
  const [compact, setCompact] = useState(false);
  const [selectedId, setSelectedId] = useState<string>(
    initialEventId ?? CONSOLE_EVENTS[2]?.id ?? '',
  );

  const transports = useMemo(
    () => ['ALL', ...Array.from(new Set(CONSOLE_EVENTS.map((e) => e.transport)))],
    [],
  );

  const rows = useMemo(() => {
    const q = search.trim().toLowerCase();
    return CONSOLE_EVENTS.filter((ev) => {
      if (verdictFilter !== 'ALL' && ev.verdict !== verdictFilter) return false;
      if (transportFilter !== 'ALL' && ev.transport !== transportFilter) return false;
      if (!q) return true;
      return (
        ev.operation.toLowerCase().includes(q) ||
        ev.reasonCode.toLowerCase().includes(q) ||
        ev.agentId.toLowerCase().includes(q) ||
        ev.transport.toLowerCase().includes(q) ||
        ev.target.toLowerCase().includes(q)
      );
    }).sort((a, b) => {
      const mul = sortDir === 'asc' ? 1 : -1;
      if (sortKey === 'seq') return (a.seq - b.seq) * mul;
      return a[sortKey].localeCompare(b[sortKey]) * mul;
    });
  }, [search, sortDir, sortKey, transportFilter, verdictFilter]);

  const selected =
    CONSOLE_EVENTS.find((ev) => ev.id === selectedId) ?? rows[0] ?? null;

  const toggleSort = (key: SortKey) => {
    if (sortKey === key) setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    else {
      setSortKey(key);
      setSortDir('asc');
    }
  };

  return (
    <>
      <div className={styles.viewHeader}>
        <div>
          <h1 className={styles.viewTitle}>Security events</h1>
          <p className={styles.viewSub}>
            Filterable, sortable ledger of 7 documented fixtures plus 2 modelled lifecycle states (<code>CONTAIN</code>, <code>KILL_SWITCH</code>)
          </p>
        </div>
        <button
          type="button"
          className={styles.ctrlBtn}
          onClick={() => setCompact((c) => !c)}
        >
          {compact ? <Rows3 size={14} aria-hidden="true" /> : <Rows2 size={14} aria-hidden="true" />}
          <span>{compact ? 'Comfortable rows' : 'Compact rows'}</span>
        </button>
      </div>

      <div className={styles.eventsSplit}>
        <div className={styles.panel}>
          <div className={styles.toolbar}>
            <div className={styles.searchWrap}>
              <Search size={13} strokeWidth={1.6} aria-hidden="true" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search operation, reason, agent…"
                aria-label="Filter security events"
                className={styles.searchInput}
              />
              {search && (
                <button
                  type="button"
                  aria-label="Clear search"
                  className={styles.filterChip}
                  onClick={() => setSearch('')}
                >
                  <X size={12} aria-hidden="true" />
                </button>
              )}
            </div>

            <select
              aria-label="Filter by transport"
              className={styles.selectInput}
              value={transportFilter}
              onChange={(e) => setTransportFilter(e.target.value)}
            >
              {transports.map((t) => (
                <option key={t} value={t}>
                  {t === 'ALL' ? 'All transports' : t}
                </option>
              ))}
            </select>
          </div>

          <div className={styles.toolbar}>
            <div className={styles.chipRow}>
              {VERDICT_FILTERS.map((v) => (
                <button
                  key={v}
                  type="button"
                  aria-pressed={verdictFilter === v}
                  className={cn(
                    styles.filterChip,
                    verdictFilter === v && styles.filterChipActive,
                  )}
                  onClick={() => setVerdictFilter(v)}
                >
                  {v === 'REQUIRE_APPROVAL' ? 'APPROVAL' : v}
                </button>
              ))}
            </div>
            <span className={styles.panelMeta}>
              {rows.length} of {CONSOLE_EVENTS.length} simulated rows
            </span>
          </div>

          {rows.length === 0 ? (
            <div className={styles.emptyState}>
              <p>No fixture events match the active filters.</p>
              <button
                type="button"
                className={styles.ctrlBtn}
                onClick={() => {
                  setSearch('');
                  setVerdictFilter('ALL');
                  setTransportFilter('ALL');
                }}
              >
                Clear filters
              </button>
            </div>
          ) : (
            <div className={styles.tableWrap} data-lenis-prevent>
              <table className={cn(styles.dataTable, compact && styles.compactTable)}>
                <thead>
                  <tr>
                    <th scope="col">
                      <button type="button" className={styles.sortBtn} onClick={() => toggleSort('seq')}>
                        <span>Seq</span>
                        <ArrowUpDown size={11} aria-hidden="true" />
                      </button>
                    </th>
                    <th scope="col">
                      <button type="button" className={styles.sortBtn} onClick={() => toggleSort('operation')}>
                        <span>Operation</span>
                        <ArrowUpDown size={11} aria-hidden="true" />
                      </button>
                    </th>
                    <th scope="col">
                      <button type="button" className={styles.sortBtn} onClick={() => toggleSort('verdict')}>
                        <span>Verdict</span>
                        <ArrowUpDown size={11} aria-hidden="true" />
                      </button>
                    </th>
                    <th scope="col">
                      <button type="button" className={styles.sortBtn} onClick={() => toggleSort('transport')}>
                        <span>Transport</span>
                        <ArrowUpDown size={11} aria-hidden="true" />
                      </button>
                    </th>
                    <th scope="col">
                      <button type="button" className={styles.sortBtn} onClick={() => toggleSort('reasonCode')}>
                        <span>Reason</span>
                        <ArrowUpDown size={11} aria-hidden="true" />
                      </button>
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((ev) => (
                    <tr
                      key={ev.id}
                      className={cn(
                        styles.rowClickable,
                        selected?.id === ev.id && styles.rowSelected,
                      )}
                      onClick={() => setSelectedId(ev.id)}
                    >
                      <td className={styles.seqCell}>0{ev.seq}</td>
                      <td className={styles.monoCell}>{ev.operation}</td>
                      <td>
                        <VerdictBadge
                          label={ev.verdict === 'REQUIRE_APPROVAL' ? 'APPROVAL' : ev.verdict}
                          tone={ev.tone}
                        />
                      </td>
                      <td className={styles.mutedMonoCell}>{ev.transport}</td>
                      <td className={styles.mutedMonoCell}>{ev.reasonCode}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Event Detail Inspector */}
        {selected && (
          <aside className={styles.inspectorPane} aria-label="Selected event detail">
            <div className={styles.panelHead}>
              <span className={styles.panelTitle}>Event inspector · 0{selected.seq}</span>
              <VerdictBadge
                label={selected.verdict === 'REQUIRE_APPROVAL' ? 'APPROVAL' : selected.verdict}
                tone={selected.tone}
              />
            </div>
            <div className={styles.inspectorBody}>
              <p className={styles.noteText}>{selected.summary}</p>
              <dl className={styles.kvList}>
                <div className={styles.kvRow}>
                  <dt>Agent</dt>
                  <dd>{selected.agentId}</dd>
                </div>
                <div className={styles.kvRow}>
                  <dt>Session</dt>
                  <dd>{selected.sessionId}</dd>
                </div>
                <div className={styles.kvRow}>
                  <dt>Status</dt>
                  <dd>{selected.httpStatus}</dd>
                </div>
                <div className={styles.kvRow}>
                  <dt>Scope</dt>
                  <dd>{selected.inspectionScope}</dd>
                </div>
                <div className={styles.kvRow}>
                  <dt>Layer</dt>
                  <dd>{selected.layer}</dd>
                </div>
                <div className={styles.kvRow}>
                  <dt>Source</dt>
                  <dd>{selected.source === 'modelled_lifecycle' ? 'Modelled lifecycle' : 'Documented fixture'}</dd>
                </div>
                <div className={styles.kvRow}>
                  <dt>Upstream</dt>
                  <dd>{selected.upstream}</dd>
                </div>
              </dl>

              <CodeBlock
                code={selected.payload}
                title="Sanitized payload"
                language="json"
              />

              <CodeBlock
                code={selected.receiptJson}
                title="Receipt v2 (placeholder)"
                language="json"
                note="Illustrative schema_version: 2 only; not a real cryptographic signature."
              />
            </div>
          </aside>
        )}
      </div>
    </>
  );
}
