import { useCallback, useEffect, useRef, useState } from 'react';
import { m, useReducedMotion } from 'motion/react';
import {
  AlertCircle,
  ArrowUpRight,
  Check,
  Lock,
  Minus,
  Shield,
} from 'lucide-react';
import {
  CAPABILITY_FILTERS,
  CAPABILITY_ITEMS,
  NOT_IMPLEMENTED_NOTES,
} from '../../data/capabilities';
import type { CapabilityItem, CapabilityStatus } from '../../data/capabilities';
import { cn } from '../../lib/cn';
import {
  ScrollTrigger,
  gsap,
  prefersReducedMotion,
  smoothScrollToAnchor,
} from '../../lib/gsapEngine';
import { DURATION, EASE_OUT } from '../../lib/motion';
import { TextReveal } from '../ui';
import styles from './CapabilitiesSection.module.css';

type FilterId = 'all' | CapabilityStatus;

const STACK_MEDIA_QUERY = '(min-width: 64rem) and (min-height: 40rem)';
const MAX_VISUAL_DEPTH = 5;
const PEEK_STEP_PX = 9;
const SCALE_STEP = 0.024;

function statusIcon(status: CapabilityStatus) {
  const props = { size: 13, strokeWidth: 1.85, 'aria-hidden': true as const };
  switch (status) {
    case 'implemented':
      return <Check {...props} className={styles.iconImplemented} />;
    case 'opt-in':
      return <Lock {...props} className={styles.iconOptIn} />;
    case 'partial':
      return <AlertCircle {...props} className={styles.iconPartial} />;
    case 'conditional':
      return <Shield {...props} className={styles.iconConditional} />;
  }
}

function statusPillClass(status: CapabilityStatus): string {
  switch (status) {
    case 'implemented':
      return styles.pillImplemented ?? '';
    case 'opt-in':
      return styles.pillOptIn ?? '';
    case 'partial':
      return styles.pillPartial ?? '';
    case 'conditional':
      return styles.pillConditional ?? '';
  }
}

function peekOffsetForDepth(depth: number): number {
  const clamped = Math.min(Math.max(depth, 0), MAX_VISUAL_DEPTH);
  // Subtle perspective taper: 9px -> 17px -> 24px -> 30px -> 35px
  return -(clamped * PEEK_STEP_PX - (clamped * (clamped - 1)) / 2);
}

function CapabilityPreview({ item }: { item: CapabilityItem }) {
  switch (item.id) {
    case 'prompt-injection':
      return (
        <div className={styles.previewBox}>
          <div className={styles.previewHead}>
            <span className={styles.previewTitle}>streaming_inspection.window_bytes</span>
            <span className={styles.previewCode}>512 B default</span>
          </div>
          <p className={styles.previewLead}>
            Rolling overlap buffer inspects chunk boundaries across live streams without skipping core rules on exempt domains.
          </p>
          <ul className={styles.stepList}>
            <li className={styles.stepRow}>
              <Check size={13} strokeWidth={2} className={styles.stepCheck} aria-hidden="true" />
              <span>Agent inputs, web replies, and MCP tool payloads</span>
            </li>
            <li className={styles.stepRow}>
              <Check size={13} strokeWidth={2} className={styles.stepCheck} aria-hidden="true" />
              <span>Core floor active under <code>exempt_domains</code></span>
            </li>
            <li className={styles.stepRow}>
              <Check size={13} strokeWidth={2} className={styles.stepCheck} aria-hidden="true" />
              <span>Rolling window across SSE &amp; WebSocket text</span>
            </li>
          </ul>
        </div>
      );

    case 'dlp-redaction':
      return (
        <div className={styles.previewBox}>
          <table className={styles.previewTable}>
            <thead>
              <tr>
                <th scope="col">Pattern</th>
                <th scope="col">Validation</th>
                <th scope="col" className={styles.alignRight}>Action</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td>API keys &amp; canaries</td>
                <td className={styles.mutedCell}>Format + entropy</td>
                <td className={styles.alignRight}>
                  <span className={styles.chipMuted}>Redacted</span>
                </td>
              </tr>
              <tr>
                <td>Bitcoin addresses</td>
                <td className={styles.mutedCell}>Bech32 / Base58Check</td>
                <td className={styles.alignRight}>
                  <span className={styles.chipMuted}>Redacted</span>
                </td>
              </tr>
              <tr>
                <td>Ethereum addresses</td>
                <td className={styles.mutedCell}>EIP-55 checksum</td>
                <td className={styles.alignRight}>
                  <span className={styles.chipMuted}>Redacted</span>
                </td>
              </tr>
              <tr>
                <td>Solana addresses</td>
                <td className={styles.mutedCell}>Keyword-scoped</td>
                <td className={styles.alignRight}>
                  <span className={styles.chipMuted}>Redacted</span>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      );

    case 'mcp-security':
      return (
        <div className={styles.previewBox}>
          <div className={styles.tileGrid}>
            <div className={styles.miniTile}>
              <span className={styles.miniTileBadge}>ON</span>
              <div>
                <div className={styles.miniTileName}>mcp_input_scanning</div>
                <div className={styles.miniTileDesc}>Arguments &amp; A2A inputs</div>
              </div>
            </div>
            <div className={styles.miniTile}>
              <span className={styles.miniTileBadge}>ON</span>
              <div>
                <div className={styles.miniTileName}>mcp_tool_scanning</div>
                <div className={styles.miniTileDesc}>JSON-RPC schemas &amp; replies</div>
              </div>
            </div>
            <div className={styles.miniTile}>
              <span className={cn(styles.miniTileBadge, styles.badgeOpt)}>OPT</span>
              <div>
                <div className={styles.miniTileName}>mcp_tool_policy</div>
                <div className={styles.miniTileDesc}>Session &amp; tool-chain rules</div>
              </div>
            </div>
            <div className={styles.miniTile}>
              <span className={cn(styles.miniTileBadge, styles.badgeOpt)}>HASH</span>
              <div>
                <div className={styles.miniTileName}>mcp baseline</div>
                <div className={styles.miniTileDesc}>Canonical SHA-256 drift check</div>
              </div>
            </div>
          </div>
          <div className={styles.previewFootNote}>
            Explicit <code>false</code> in YAML disables default scanners and logs a startup warning.
          </div>
        </div>
      );

    case 'network-ssrf':
      return (
        <div className={styles.previewBox}>
          <div className={styles.previewHead}>
            <span className={styles.previewTitle}>Outbound dial path</span>
            <span className={styles.previewCode}>Pinned before connect</span>
          </div>
          <ol className={styles.gateList}>
            <li className={styles.gateRow}>
              <span className={styles.gateIndex}>1</span>
              <span className={styles.gateLabel}>Reject metadata IPs, private ranges, CRLF &amp; bad schemes</span>
              <span className={styles.gateState}>Blocked</span>
            </li>
            <li className={styles.gateRow}>
              <span className={styles.gateIndex}>2</span>
              <span className={styles.gateLabel}>Validate DNS answer before socket creation</span>
              <span className={styles.gateState}>Checked</span>
            </li>
            <li className={styles.gateRow}>
              <span className={styles.gateIndex}>3</span>
              <span className={styles.gateLabel}><code>DialScanSnapshot</code> &amp; <code>PinnedDialer</code> connect to verified IP</span>
              <span className={styles.gateState}>Pinned</span>
            </li>
            <li className={styles.gateRow}>
              <span className={styles.gateIndex}>4</span>
              <span className={styles.gateLabel}>Pre-check <code>/fetch</code> redirects &amp; 3xx <code>Location</code> headers</span>
              <span className={styles.gateState}>Verified</span>
            </li>
          </ol>
        </div>
      );

    case 'policy-enforcement':
      return (
        <div className={styles.previewBox}>
          <table className={cn(styles.previewTable, styles.compactTable)}>
            <thead>
              <tr>
                <th scope="col">Order</th>
                <th scope="col">Verdict</th>
                <th scope="col" className={styles.alignRight}>Behavior</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td className={styles.monoIdx}>01</td>
                <td><span className={cn(styles.verdictChip, styles.vKill)}>KILL_SWITCH</span></td>
                <td className={styles.alignRightMuted}>Immediate halt</td>
              </tr>
              <tr>
                <td className={styles.monoIdx}>02</td>
                <td><span className={cn(styles.verdictChip, styles.vContain)}>CONTAIN</span></td>
                <td className={styles.alignRightMuted}>Bounded isolation</td>
              </tr>
              <tr>
                <td className={styles.monoIdx}>03</td>
                <td><span className={cn(styles.verdictChip, styles.vBlock)}>BLOCK</span></td>
                <td className={styles.alignRightMuted}>Hard deny floor</td>
              </tr>
              <tr>
                <td className={styles.monoIdx}>04</td>
                <td><span className={cn(styles.verdictChip, styles.vApprove)}>REQUIRE_APPROVAL</span></td>
                <td className={styles.alignRightMuted}>Operator gate</td>
              </tr>
              <tr className={styles.rowSoft}>
                <td className={styles.monoIdx}>05</td>
                <td><span className={cn(styles.verdictChip, styles.vWarn)}>WARN</span></td>
                <td className={styles.alignRightMuted}>Advisory log</td>
              </tr>
              <tr className={styles.rowSoft}>
                <td className={styles.monoIdx}>06</td>
                <td><span className={cn(styles.verdictChip, styles.vAllow)}>ALLOW</span></td>
                <td className={styles.alignRightMuted}>Pass through</td>
              </tr>
            </tbody>
          </table>
        </div>
      );

    case 'approvals':
      return (
        <div className={styles.previewBox}>
          <div className={styles.threadStack}>
            <div className={styles.threadIncoming}>
              <span className={styles.threadAvatar}>AG</span>
              <div className={styles.threadBubble}>
                Sensitive action paused — SHA-256 bound to session, agent, transport, action, target, args digest &amp; policy hash.
              </div>
            </div>
            <div className={styles.threadIncoming}>
              <span className={styles.threadAvatar}>OP</span>
              <div className={styles.threadBubble}>
                Reviewed via bearer-authenticated <code>/api/v1/approvals</code>
              </div>
            </div>
            <div className={styles.threadOutgoing}>
              <p className={styles.threadReply}>
                Confirmation code stays off the caller path. Reused IDs fail as <code>approval_replay</code>.
              </p>
              <span className={styles.threadConfirm}>
                <Check size={12} strokeWidth={2.2} aria-hidden="true" />
                One-time approval · watchman approve
              </span>
            </div>
          </div>
        </div>
      );

    case 'killswitch-containment':
      return (
        <div className={styles.previewBox}>
          <div className={styles.tileGrid}>
            <div className={styles.miniTile}>
              <span className={cn(styles.miniTileBadge, styles.badgeKill)}>T1</span>
              <div>
                <div className={styles.miniTileName}>Config trigger</div>
                <div className={styles.miniTileDesc}>Static policy switch</div>
              </div>
            </div>
            <div className={styles.miniTile}>
              <span className={cn(styles.miniTileBadge, styles.badgeKill)}>T2</span>
              <div>
                <div className={styles.miniTileName}>Admin API</div>
                <div className={styles.miniTileDesc}>Bearer-authenticated stop</div>
              </div>
            </div>
            <div className={styles.miniTile}>
              <span className={cn(styles.miniTileBadge, styles.badgeKill)}>T3</span>
              <div>
                <div className={styles.miniTileName}>SIGUSR1</div>
                <div className={styles.miniTileDesc}>Direct OS signal</div>
              </div>
            </div>
            <div className={styles.miniTile}>
              <span className={cn(styles.miniTileBadge, styles.badgeKill)}>T4</span>
              <div>
                <div className={styles.miniTileName}>Sentinel file</div>
                <div className={styles.miniTileDesc}>Local filesystem latch</div>
              </div>
            </div>
          </div>
          <div className={styles.previewFootNote}>
            <code>ConnRegistry</code> closes active WebSocket relays, CONNECT tunnels, SSE streams &amp; tracked child processes.
          </div>
        </div>
      );

    case 'subprocess-supervision':
      return (
        <div className={styles.previewBox}>
          <table className={styles.previewTable}>
            <thead>
              <tr>
                <th scope="col">Platform</th>
                <th scope="col">Process controls</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td className={styles.osLabel}>Linux</td>
                <td className={styles.mutedCell}>
                  <code>Setpgid</code>, parent-death signal, pre-exec <code>setrlimit</code>, opt-in <code>CLONE_NEWNET</code>
                </td>
              </tr>
              <tr>
                <td className={styles.osLabel}>macOS</td>
                <td className={styles.mutedCell}>
                  Process-group cleanup, optional Seatbelt <code>(deny network*)</code>
                </td>
              </tr>
              <tr>
                <td className={styles.osLabel}>Windows</td>
                <td className={styles.mutedCell}>
                  <code>CREATE_SUSPENDED</code>, Job Object, <code>NtResumeProcess</code>, <code>CTRL_BREAK</code>
                </td>
              </tr>
            </tbody>
          </table>
          <div className={styles.previewFootNote}>
            Default <code>network_mode</code> is <code>inherit</code>; Windows &amp; js-wasm fail closed for <code>deny</code>.
          </div>
        </div>
      );

    case 'evidence-audit':
      return (
        <div className={styles.previewBox}>
          <div className={styles.previewHead}>
            <span className={styles.previewTitle}>Canonical receipt · schema_version: 2</span>
            <span className={styles.previewCode}>Ed25519 optional</span>
          </div>
          <dl className={styles.docList}>
            <div className={styles.docRow}>
              <dt>Signing purpose</dt>
              <dd><code>receipt-signing</code> (legacy v1 verifiable)</dd>
            </div>
            <div className={styles.docRow}>
              <dt>Exclusive lock</dt>
              <dd><code>flock</code> / <code>LockFileEx</code> + <code>recorder.lease</code></dd>
            </div>
            <div className={styles.docRow}>
              <dt>Second writer</dt>
              <dd>Rejected with <code>ErrWriterActive</code></dd>
            </div>
            <div className={styles.docRow}>
              <dt>Remote fail_closed</dt>
              <dd>Appends signed <code>BLOCK</code> correction receipt</dd>
            </div>
          </dl>
        </div>
      );

    default:
      return (
        <div className={styles.previewBox}>
          <ul className={styles.stepList}>
            {item.controls.map((line) => (
              <li key={line} className={styles.stepRow}>
                <Check size={13} strokeWidth={2} className={styles.stepCheck} aria-hidden="true" />
                <span>{line}</span>
              </li>
            ))}
          </ul>
        </div>
      );
  }
}

interface CapabilityDeckProps {
  items: readonly CapabilityItem[];
  onMeasureHeader: () => void;
  progressTextRef: React.RefObject<HTMLSpanElement | null>;
}

/** Keyed by active filter so switching subsets cleanly remounts refs and GSAP triggers. */
function CapabilityDeck({
  items,
  onMeasureHeader,
  progressTextRef,
}: CapabilityDeckProps) {
  const deckRef = useRef<HTMLDivElement>(null);
  const slotRefs = useRef<(HTMLDivElement | null)[]>([]);
  const innerRefs = useRef<(HTMLElement | null)[]>([]);
  const leftRefs = useRef<(HTMLDivElement | null)[]>([]);
  const rightRefs = useRef<(HTMLDivElement | null)[]>([]);
  const dimRefs = useRef<(HTMLDivElement | null)[]>([]);

  useEffect(() => {
    const deck = deckRef.current;
    if (!deck) return;

    const count = items.length;
    slotRefs.current.length = count;
    innerRefs.current.length = count;
    leftRefs.current.length = count;
    rightRefs.current.length = count;
    dimRefs.current.length = count;

    const clearInlineStyles = () => {
      for (let i = 0; i < count; i += 1) {
        const inner = innerRefs.current[i];
        const left = leftRefs.current[i];
        const right = rightRefs.current[i];
        const dim = dimRefs.current[i];
        if (inner) gsap.set(inner, { clearProps: 'transform' });
        if (left) gsap.set(left, { clearProps: 'opacity,filter,pointerEvents' });
        if (right) gsap.set(right, { clearProps: 'opacity,filter,pointerEvents' });
        if (dim) gsap.set(dim, { opacity: 0 });
      }
      if (progressTextRef.current) {
        progressTextRef.current.textContent = `01 / ${String(count).padStart(2, '0')}`;
      }
    };

    if (prefersReducedMotion()) {
      clearInlineStyles();
      return;
    }

    const mm = gsap.matchMedia();

    mm.add(STACK_MEDIA_QUERY, () => {
      let cachedBaseTop = 0;
      let cachedCardH = 368;

      const readMetrics = () => {
        const firstSlot = slotRefs.current[0];
        if (!firstSlot) return;
        const computedTop = Number.parseFloat(getComputedStyle(firstSlot).top);
        cachedBaseTop = Number.isFinite(computedTop) ? computedTop : 244;
        const firstInner = innerRefs.current[0];
        if (firstInner) {
          cachedCardH = Math.max(280, firstInner.offsetHeight);
        }
      };

      const applyDeckDepth = () => {
        const coverRange = cachedCardH * 0.94;
        const slots = slotRefs.current;
        const covers: number[] = new Array<number>(count).fill(0);

        for (let k = 1; k < count; k += 1) {
          const slot = slots[k];
          if (!slot) continue;
          const rectTop = slot.getBoundingClientRect().top;
          const raw = (cachedBaseTop + coverRange - rectTop) / coverRange;
          covers[k] = Math.min(1, Math.max(0, raw));
        }

        let frontFloat = 0;
        for (let k = 1; k < count; k += 1) {
          frontFloat += covers[k] ?? 0;
        }
        const activeNumber = Math.min(count, Math.max(1, Math.round(frontFloat) + 1));
        if (progressTextRef.current) {
          progressTextRef.current.textContent = `${String(activeNumber).padStart(2, '0')} / ${String(count).padStart(2, '0')}`;
        }

        for (let j = 0; j < count; j += 1) {
          let depth = 0;
          for (let k = j + 1; k < count; k += 1) {
            depth += covers[k] ?? 0;
          }
          const inner = innerRefs.current[j];
          const left = leftRefs.current[j];
          const right = rightRefs.current[j];
          const dim = dimRefs.current[j];
          const clampedDepth = Math.min(depth, MAX_VISUAL_DEPTH);
          const scale = 1 - clampedDepth * SCALE_STEP;
          const y = peekOffsetForDepth(depth);
          const dimOpacity = Math.min(0.62, clampedDepth * 0.22);
          // Dissolve + softly blur covered card content so translucent Liquid Glass never shows ghost text
          const contentFade = Math.min(1, Math.max(0, (depth - 0.08) / 0.56));
          const contentOpacity = 1 - contentFade;
          const contentBlur = depth > 0.02 && contentFade < 1 ? (depth * 14).toFixed(1) : '';
          const blurValue = contentBlur ? `blur(${contentBlur}px)` : 'none';
          const pe = depth > 0.45 ? 'none' : 'auto';

          if (inner) {
            inner.style.transform =
              depth > 0.001
                ? `translate3d(0, ${y.toFixed(2)}px, 0) scale(${scale.toFixed(4)})`
                : 'translate3d(0, 0px, 0) scale(1)';
          }
          if (left) {
            left.style.opacity = contentOpacity.toFixed(3);
            left.style.filter = blurValue;
            left.style.pointerEvents = pe;
          }
          if (right) {
            right.style.opacity = contentOpacity.toFixed(3);
            right.style.filter = blurValue;
            right.style.pointerEvents = pe;
          }
          if (dim) {
            dim.style.opacity = dimOpacity.toFixed(3);
          }
        }
      };

      readMetrics();
      applyDeckDepth();

      const onResize = () => {
        onMeasureHeader();
        readMetrics();
        applyDeckDepth();
      };

      const st = ScrollTrigger.create({
        trigger: deck,
        start: 'top bottom',
        end: 'bottom top',
        onUpdate: applyDeckDepth,
        onRefresh: onResize,
      });

      window.addEventListener('resize', onResize, { passive: true });
      window.addEventListener('scroll', applyDeckDepth, { passive: true });

      return () => {
        st.kill();
        window.removeEventListener('resize', onResize);
        window.removeEventListener('scroll', applyDeckDepth);
        clearInlineStyles();
      };
    });

    return () => {
      mm.revert();
    };
  }, [items.length, onMeasureHeader, progressTextRef]);

  return (
    <div ref={deckRef} className={styles.deck} data-cap-deck>
      {items.map((item, idx) => (
        <div
          key={item.id}
          ref={(el) => {
            slotRefs.current[idx] = el;
          }}
          className={styles.cardSlot}
          style={{ zIndex: idx + 1 }}
          data-cap-slot={item.id}
        >
          <article
            ref={(el) => {
              innerRefs.current[idx] = el;
            }}
            className={styles.card}
            aria-labelledby={`cap-title-${item.id}`}
            data-cap-card={item.id}
          >
            <div
              ref={(el) => {
                dimRefs.current[idx] = el;
              }}
              className={styles.cardDimmer}
              aria-hidden="true"
            />

            <div
              ref={(el) => {
                leftRefs.current[idx] = el;
              }}
              className={styles.cardLeft}
            >
              <div className={styles.cardMetaTop}>
                <span className={cn(styles.statusPill, statusPillClass(item.status))}>
                  {statusIcon(item.status)}
                  <span>{item.statusLabel}</span>
                </span>
                <span className={styles.cardIndex}>
                  {String(idx + 1).padStart(2, '0')}
                </span>
              </div>

              <div className={styles.cardCopy}>
                <h3 id={`cap-title-${item.id}`} className={styles.cardTitle}>
                  {item.domain}
                </h3>
                <p className={styles.cardSummary}>{item.summary}</p>
              </div>

              <div className={styles.boundaryLine}>
                <span className={styles.boundaryLabel}>Known boundary</span>
                <p className={styles.boundaryText}>{item.limitation}</p>
              </div>

              <div className={styles.cardFooter}>
                <ul className={styles.pkgList} aria-label="Go packages">
                  {item.packages.slice(0, 3).map((pkg) => (
                    <li key={pkg}>
                      <code className={styles.pkgCode}>{pkg}</code>
                    </li>
                  ))}
                </ul>
                <a
                  href={item.sourceUrl}
                  className={styles.sourceLink}
                  target="_blank"
                  rel="noopener noreferrer"
                >
                  <span>{item.sourceLabel}</span>
                  <ArrowUpRight size={13} strokeWidth={1.6} aria-hidden="true" />
                </a>
              </div>
            </div>

            <div
              ref={(el) => {
                rightRefs.current[idx] = el;
              }}
              className={styles.cardRight}
            >
              <CapabilityPreview item={item} />
            </div>
          </article>
        </div>
      ))}
    </div>
  );
}

export function CapabilitiesSection() {
  const [filter, setFilter] = useState<FilterId>('all');
  const sectionRef = useRef<HTMLElement>(null);
  const headerRef = useRef<HTMLDivElement>(null);
  const progressTextRef = useRef<HTMLSpanElement>(null);
  const prefersReduced = useReducedMotion();

  const visibleItems =
    filter === 'all'
      ? CAPABILITY_ITEMS
      : CAPABILITY_ITEMS.filter((item) => item.status === filter);

  const countFor = (id: FilterId) =>
    id === 'all'
      ? CAPABILITY_ITEMS.length
      : CAPABILITY_ITEMS.filter((item) => item.status === id).length;

  const measureHeaderHeight = useCallback(() => {
    const section = sectionRef.current;
    const header = headerRef.current;
    if (!section || !header) return;
    const h = Math.ceil(header.getBoundingClientRect().height);
    section.style.setProperty('--cap-header-h', `${h}px`);
  }, []);

  useEffect(() => {
    measureHeaderHeight();
    const header = headerRef.current;
    if (!header) return;
    const ro = new ResizeObserver(measureHeaderHeight);
    ro.observe(header);
    return () => ro.disconnect();
  }, [measureHeaderHeight]);

  const handleFilterChange = (nextFilter: FilterId) => {
    setFilter(nextFilter);
    const sec = sectionRef.current;
    if (sec) {
      const rect = sec.getBoundingClientRect();
      if (rect.top < -80) {
        smoothScrollToAnchor('capabilities');
      }
    }
    requestAnimationFrame(() => {
      requestAnimationFrame(() => {
        measureHeaderHeight();
        ScrollTrigger.refresh();
      });
    });
  };

  return (
    <section
      ref={sectionRef}
      id="capabilities"
      aria-labelledby="capabilities-heading"
      className={cn('surface-paper section-rule-top', styles.section)}
    >
      {/* Full-bleed sticky header locks below SiteHeader with zero container color seam */}
      <div ref={headerRef} className={styles.stickyHeader}>
        <div className={cn('container', styles.stickyHeaderInner)}>
          <div className={styles.eyebrowRow}>
            <span className={styles.seam} aria-hidden="true" />
            <span className={styles.eyebrowText}>Capabilities</span>
          </div>

          <div className={styles.titleRow}>
            <TextReveal
              as="h2"
              id="capabilities-heading"
              text="What Watchman checks,"
              mutedSuffix="and where it stops."
              className={styles.heading}
            />
            <span ref={progressTextRef} className={styles.deckCounter} aria-hidden="true">
              01 / {String(visibleItems.length).padStart(2, '0')}
            </span>
          </div>

          <fieldset className={styles.filterBar}>
            <legend className="sr-only">Filter capabilities by status</legend>
            {CAPABILITY_FILTERS.map((entry) => {
              const active = filter === entry.id;
              return (
                <button
                  key={entry.id}
                  type="button"
                  aria-pressed={active}
                  className={cn(styles.filterButton, active && styles.filterActive)}
                  onClick={() => handleFilterChange(entry.id)}
                >
                  <span>{entry.label}</span>
                  <span className={styles.filterCount}>{countFor(entry.id)}</span>
                  {active && (
                    <m.span
                      layoutId="cap-filter-line"
                      className={styles.filterUnderline}
                      transition={{
                        duration: prefersReduced ? 0 : DURATION.short,
                        ease: EASE_OUT,
                      }}
                    />
                  )}
                </button>
              );
            })}
          </fieldset>
        </div>
      </div>

      <div className="container">
        {/* Sticky vertical pipeline deck — cards stack and tuck beneath the header */}
        <CapabilityDeck
          key={filter}
          items={visibleItems}
          onMeasureHeader={measureHeaderHeight}
          progressTextRef={progressTextRef}
        />

        {/* Non-goals disclosure strip revealed as the full stack releases */}
        <div className={styles.exclusions}>
          <span className={styles.exclusionsTitle}>Not built in today</span>
          <ul className={styles.exclusionsList}>
            {NOT_IMPLEMENTED_NOTES.map((note) => (
              <li key={note} className={styles.exclusionItem}>
                <Minus
                  size={12}
                  strokeWidth={1.75}
                  className={styles.exclusionDash}
                  aria-hidden="true"
                />
                <span>{note}</span>
              </li>
            ))}
          </ul>
        </div>
      </div>
    </section>
  );
}
