import { useState } from 'react';
import { PLATFORM_CAPABILITIES, REPO_PRESETS } from '../../data/consoleData';
import { ALL_REGISTERED_PATHS } from '../../data/networkPaths';
import { cn } from '../../lib/cn';
import { CodeBlock } from '../ui';
import styles from './ConsoleViews.module.css';

export function ConfigurationView() {
  const [selectedId, setSelectedId] = useState(REPO_PRESETS[0]?.id ?? 'balanced');
  const active = REPO_PRESETS.find((p) => p.id === selectedId) ?? REPO_PRESETS[0];

  if (!active) return null;

  return (
    <>
      <div className={styles.viewHeader}>
        <div>
          <h1 className={styles.viewTitle}>Configuration presets</h1>
          <p className={styles.viewSub}>
            Verbatim core excerpts from all 7 YAML starter files inside <code>configs/</code>. Strict single-document loader rejects unknown fields and wrong types.
          </p>
        </div>
      </div>

      <div className={styles.gridAsym}>
        <div className={styles.panel}>
          <div className={styles.panelHead}>
            <span className={styles.panelTitle}>{active.filename}</span>
            <span className={styles.panelMeta}>mode: {active.mode}</span>
          </div>
          <div className={styles.panelBody} style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-md)' }}>
            <p className={styles.noteText}>{active.summary}</p>
            <div className={styles.kpiGrid} style={{ gridTemplateColumns: 'repeat(3, minmax(0, 1fr))' }}>
              <div className={styles.kpiCard}>
                <span className={styles.kpiLabel}>enforce</span>
                <span className={styles.monoCell}>{String(active.enforce)}</span>
              </div>
              <div className={styles.kpiCard}>
                <span className={styles.kpiLabel}>response_scanning</span>
                <span className={styles.monoCell}>{active.responseScan}</span>
              </div>
              <div className={styles.kpiCard}>
                <span className={styles.kpiLabel}>mcp_tool_policy</span>
                <span className={styles.monoCell}>{active.mcpToolPolicy}</span>
              </div>
            </div>
            <CodeBlock
              code={active.yaml}
              title={active.filename}
              language="yaml"
              lineNumbers
            />
          </div>
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-md)' }}>
          <div className={styles.panel}>
            <div className={styles.panelHead}>
              <span className={styles.panelTitle}>Built-in presets (7)</span>
            </div>
            <div className={styles.presetList}>
              {REPO_PRESETS.map((p) => (
                <button
                  key={p.id}
                  type="button"
                  aria-pressed={p.id === active.id}
                  className={cn(styles.presetBtn, p.id === active.id && styles.presetBtnActive)}
                  onClick={() => setSelectedId(p.id)}
                >
                  <span className={styles.presetFile}>{p.filename.replace('configs/', '')}</span>
                  <span className={styles.presetMode}>{p.mode}</span>
                </button>
              ))}
            </div>
          </div>

          <div className={styles.panel}>
            <div className={styles.panelHead}>
              <span className={styles.panelTitle}>Generate & validate locally</span>
            </div>
            <div className={styles.panelBody}>
              <CodeBlock
                language="shell"
                title="Watchman CLI"
                code={`watchman generate config \\
  --preset ${active.id} \\
  -o watchman.yaml

watchman check --config watchman.yaml`}
              />
            </div>
          </div>
        </div>
      </div>
    </>
  );
}

export function SystemStatusView() {
  const [filter, setFilter] = useState<'ALL' | 'FULLY_ENFORCED' | 'PARTIALLY_ENFORCED' | 'UNPROTECTED' | 'UNSUPPORTED'>('ALL');
  const filteredPaths =
    filter === 'ALL'
      ? ALL_REGISTERED_PATHS
      : ALL_REGISTERED_PATHS.filter((p) => p.classification === filter);

  return (
    <>
      <div className={styles.viewHeader}>
        <div>
          <h1 className={styles.viewTitle}>System status & egress registry</h1>
          <p className={styles.viewSub}>
            Honest pre-release status, platform isolation support, open architectural risks, and all 27 registered network paths.
          </p>
        </div>
      </div>

      <div className={styles.kpiGrid}>
        <div className={styles.kpiCard}>
          <span className={styles.kpiLabel}>Release status</span>
          <span className={styles.kpiValue}>Pre-1.0</span>
          <span className={styles.kpiMeta}>Source only · no published binaries</span>
        </div>
        <div className={styles.kpiCard}>
          <span className={styles.kpiLabel}>Go toolchain</span>
          <span className={styles.kpiValue}>1.26.12</span>
          <span className={styles.kpiMeta}>gobwas/ws v1.6.0 (GO-2026-7150 fixed)</span>
        </div>
        <div className={styles.kpiCard}>
          <span className={styles.kpiLabel}>Open owner risks</span>
          <span className={styles.kpiValue}>R-01 / R-02</span>
          <span className={styles.kpiMeta}>Direct sockets · opaque CONNECT</span>
        </div>
        <div className={styles.kpiCard}>
          <span className={styles.kpiLabel}>External audit</span>
          <span className={styles.kpiValue}>None</span>
          <span className={styles.kpiMeta}>Project-authored reviews only</span>
        </div>
      </div>

      <div className={styles.panel}>
        <div className={styles.panelHead}>
          <span className={styles.panelTitle}>Platform supervision & isolation capabilities</span>
          <span className={styles.panelMeta}>internal/process/capabilities.go</span>
        </div>
        <div className={styles.tableWrap}>
          <table className={styles.dataTable}>
            <thead>
              <tr>
                <th scope="col">Platform</th>
                <th scope="col">Process supervision</th>
                <th scope="col">Resource limits</th>
                <th scope="col">network_mode: deny</th>
                <th scope="col">Status</th>
              </tr>
            </thead>
            <tbody>
              {PLATFORM_CAPABILITIES.map((row) => (
                <tr key={row.platform}>
                  <td className={styles.monoCell}>{row.platform}</td>
                  <td>{row.processGroup}</td>
                  <td>{row.rlimits}</td>
                  <td>{row.networkDeny}</td>
                  <td>
                    <span
                      className={cn(
                        styles.badgeText,
                        row.status === 'Verified locally' && styles.badgeAllow,
                        row.status === 'Cross-compiled' && styles.badgeWarn,
                      )}
                    >
                      {row.status}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className={styles.panel}>
        <div className={styles.toolbar}>
          <span className={styles.panelTitle}>Registered egress paths ({filteredPaths.length} / 27)</span>
          <div className={styles.chipRow}>
            {(
              [
                ['ALL', 'All (27)'],
                ['FULLY_ENFORCED', 'Enforced (18)'],
                ['PARTIALLY_ENFORCED', 'Partial (3)'],
                ['UNPROTECTED', 'Unprotected (3)'],
                ['UNSUPPORTED', 'Unsupported (3)'],
              ] as const
            ).map(([id, label]) => (
              <button
                key={id}
                type="button"
                aria-pressed={filter === id}
                className={cn(styles.filterChip, filter === id && styles.filterChipActive)}
                onClick={() => setFilter(id)}
              >
                {label}
              </button>
            ))}
          </div>
        </div>
        <div className={styles.tableWrap} data-lenis-prevent>
          <table className={cn(styles.dataTable, styles.compactTable)}>
            <thead>
              <tr>
                <th scope="col">Path ID</th>
                <th scope="col">Transport</th>
                <th scope="col">Classification</th>
                <th scope="col">Behavior</th>
              </tr>
            </thead>
            <tbody>
              {filteredPaths.map((p) => (
                <tr key={p.id}>
                  <td className={styles.monoCell}>{p.id}</td>
                  <td className={styles.monoCell}>{p.transport}</td>
                  <td>
                    <span
                      className={cn(
                        styles.badgeText,
                        p.classification === 'FULLY_ENFORCED' && styles.badgeAllow,
                        p.classification === 'PARTIALLY_ENFORCED' && styles.badgeWarn,
                        p.classification === 'UNPROTECTED' && styles.badgeBlock,
                      )}
                    >
                      {p.classification}
                    </span>
                  </td>
                  <td>{p.note}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </>
  );
}
