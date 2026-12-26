import { useCallback, useEffect, useRef, useState } from 'react';
import { AnimatePresence, m, useReducedMotion } from 'motion/react';
import {
  AlertCircle,
  ArrowUpRight,
  Check,
  ChevronLeft,
  ChevronRight,
  Lock,
  Minus,
  Plus,
  Shield,
} from 'lucide-react';
import visualContainment from '../../assets/visual-containment.jpg';
import {
  CAPABILITY_FILTERS,
  CAPABILITY_ITEMS,
  NOT_IMPLEMENTED_NOTES,
} from '../../data/capabilities';
import type { CapabilityItem, CapabilityStatus } from '../../data/capabilities';
import { cn } from '../../lib/cn';
import { gsap, prefersReducedMotion } from '../../lib/gsapEngine';
import { DURATION, EASE_OUT } from '../../lib/motion';
import { SectionShell } from '../ui';
import styles from './CapabilitiesSection.module.css';

type FilterId = 'all' | CapabilityStatus;

function statusIcon(status: CapabilityStatus) {
  const props = { size: 13, strokeWidth: 1.75, 'aria-hidden': true as const };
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

export function CapabilitiesSection() {
  const [filter, setFilter] = useState<FilterId>('all');
  const [selectedId, setSelectedId] = useState<string | null>('mcp-security');
  const [canScrollLeft, setCanScrollLeft] = useState(false);
  const [canScrollRight, setCanScrollRight] = useState(true);
  const sectionScopeRef = useRef<HTMLDivElement>(null);
  const trackRef = useRef<HTMLUListElement>(null);
  const prefersReduced = useReducedMotion();

  const visibleItems =
    filter === 'all'
      ? CAPABILITY_ITEMS
      : CAPABILITY_ITEMS.filter((item) => item.status === filter);

  const activeItem: CapabilityItem | null =
    selectedId === null
      ? null
      : (visibleItems.find((item) => item.id === selectedId) ?? null);

  const countFor = (id: FilterId) =>
    id === 'all'
      ? CAPABILITY_ITEMS.length
      : CAPABILITY_ITEMS.filter((item) => item.status === id).length;

  const updateScrollBounds = useCallback(() => {
    const el = trackRef.current;
    if (!el) return;
    const maxScroll = el.scrollWidth - el.clientWidth;
    setCanScrollLeft(el.scrollLeft > 4);
    setCanScrollRight(maxScroll - el.scrollLeft > 4);
  }, []);

  useEffect(() => {
    const el = trackRef.current;
    if (!el) return;
    updateScrollBounds();
    const ro = new ResizeObserver(updateScrollBounds);
    ro.observe(el);
    el.addEventListener('scroll', updateScrollBounds, { passive: true });
    return () => {
      ro.disconnect();
      el.removeEventListener('scroll', updateScrollBounds);
    };
  }, [updateScrollBounds]);

  useEffect(() => {
    if (prefersReducedMotion()) return;
    const scope = sectionScopeRef.current;
    if (!scope) return;

    const ctx = gsap.context(() => {
      const cards = scope.querySelectorAll('[data-cap-card]');
      if (cards.length === 0) return;

      gsap.from(cards, {
        y: 28,
        opacity: 0,
        duration: 0.72,
        stagger: 0.055,
        ease: 'power3.out',
        clearProps: 'transform,opacity',
        scrollTrigger: {
          trigger: scope.querySelector('[data-cap-track]'),
          start: 'top 86%',
          once: true,
        },
      });
    }, scope);

    return () => ctx.revert();
  }, []);

  const handleFilterChange = (nextFilter: FilterId) => {
    setFilter(nextFilter);
    const nextItems =
      nextFilter === 'all'
        ? CAPABILITY_ITEMS
        : CAPABILITY_ITEMS.filter((item) => item.status === nextFilter);
    if (selectedId && !nextItems.some((item) => item.id === selectedId)) {
      setSelectedId(nextItems[0]?.id ?? null);
    }
    if (trackRef.current) {
      trackRef.current.scrollTo({ left: 0, behavior: prefersReduced ? 'auto' : 'smooth' });
    }
    requestAnimationFrame(updateScrollBounds);
  };

  const scrollCarousel = (direction: -1 | 1) => {
    const el = trackRef.current;
    if (!el) return;
    const firstCard = el.querySelector<HTMLElement>('li');
    const step = firstCard ? firstCard.offsetWidth + 20 : el.clientWidth * 0.75;
    el.scrollBy({
      left: direction * step,
      behavior: prefersReduced ? 'auto' : 'smooth',
    });
  };

  const handleCardToggle = (id: string) => {
    setSelectedId((prev) => (prev === id ? null : id));
  };

  return (
    <SectionShell
      id="capabilities"
      headingId="capabilities-heading"
      eyebrow="Capabilities"
      title="What Watchman checks,"
      mutedTitle="and where it stops."
      lead="Inspect each protection domain individually—separating default controls, opt-in enforcement, pattern heuristics, and OS-dependent supervision."
      surface="paper"
      ruleTop
      showSeam
    >
      <div ref={sectionScopeRef} className={styles.wrapper}>
        {/* Underline filter tabs with live tabular counts */}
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
                    transition={{ duration: prefersReduced ? 0 : DURATION.short, ease: EASE_OUT }}
                  />
                )}
              </button>
            );
          })}
        </fieldset>

        {/* Apple-style horizontal scroll-snap showcase carousel */}
        <div
          className={cn(
            styles.carouselFrame,
            canScrollLeft && styles.fadeLeft,
            canScrollRight && styles.fadeRight,
          )}
        >
          <ul
            ref={trackRef}
            data-cap-track
            className={styles.carouselTrack}
            aria-label="Capability domains"
          >
            {visibleItems.map((item, idx) => {
              const isSelected = activeItem?.id === item.id;
              return (
                <li key={item.id} className={styles.carouselSlide}>
                  <button
                    type="button"
                    data-cap-card
                    aria-pressed={isSelected}
                    aria-controls="capability-detail-sheet"
                    aria-labelledby={`cap-title-${item.id}`}
                    className={cn(styles.card, isSelected && styles.cardSelected)}
                    onClick={() => handleCardToggle(item.id)}
                  >
                    <div className={styles.cardTop}>
                      <span className={styles.cardEyebrow}>
                        {statusIcon(item.status)}
                        <span>{item.statusLabel}</span>
                      </span>
                      <span className={styles.cardIndex}>
                        {String(idx + 1).padStart(2, '0')}
                      </span>
                    </div>

                    <div className={styles.cardBody}>
                      <h3 id={`cap-title-${item.id}`} className={styles.cardTitle}>
                        {item.domain}
                      </h3>
                      <p className={styles.cardSummary}>{item.summary}</p>
                    </div>

                    <div className={styles.cardBottom}>
                      <span className={styles.cardMeta}>
                        {item.packages[0]}
                      </span>
                      <span
                        className={cn(styles.plusButton, isSelected && styles.plusButtonActive)}
                        aria-hidden="true"
                      >
                        <Plus size={18} strokeWidth={1.75} />
                      </span>
                    </div>
                  </button>
                </li>
              );
            })}
          </ul>
        </div>

        {/* Circular Apple-style scroll controls below right edge */}
        <div className={styles.carouselControls}>
          <span className={styles.carouselHint}>
            {visibleItems.length} {visibleItems.length === 1 ? 'domain' : 'domains'} — select any card to inspect boundaries
          </span>
          <div className={styles.arrowGroup}>
            <button
              type="button"
              className={styles.arrowBtn}
              aria-label="Scroll capabilities left"
              disabled={!canScrollLeft}
              onClick={() => scrollCarousel(-1)}
            >
              <ChevronLeft size={18} strokeWidth={1.75} aria-hidden="true" />
            </button>
            <button
              type="button"
              className={styles.arrowBtn}
              aria-label="Scroll capabilities right"
              disabled={!canScrollRight}
              onClick={() => scrollCarousel(1)}
            >
              <ChevronRight size={18} strokeWidth={1.75} aria-hidden="true" />
            </button>
          </div>
        </div>

        {/* De-boxed hairline detail sheet beneath the carousel */}
        <div id="capability-detail-sheet" aria-live="polite">
          <AnimatePresence mode="wait" initial={false}>
            {activeItem && (
              <m.div
                key={activeItem.id}
                initial={prefersReduced ? { opacity: 1 } : { opacity: 0, y: 12 }}
                animate={{ opacity: 1, y: 0 }}
                exit={prefersReduced ? { opacity: 0 } : { opacity: 0, y: -6 }}
                transition={{ duration: prefersReduced ? 0 : DURATION.short, ease: EASE_OUT }}
                className={styles.detailSheet}
              >
                <div className={styles.detailLeadCol}>
                  <div className={styles.sheetStatus}>
                    {statusIcon(activeItem.status)}
                    <span>{activeItem.statusLabel}</span>
                  </div>
                  <h3 className={styles.sheetTitle}>{activeItem.domain}</h3>
                  <p className={styles.sheetSummary}>{activeItem.summary}</p>

                  <div className={styles.containmentVisualWrap} aria-hidden="true">
                    <img
                      src={visualContainment}
                      alt=""
                      className={styles.containmentVisual}
                      loading="lazy"
                      decoding="async"
                    />
                  </div>
                </div>

                <div className={styles.detailContentCol}>
                  <div className={styles.sheetSection}>
                    <span className={styles.sheetLabel}>Implemented controls</span>
                    <ul className={styles.controlsList}>
                      {activeItem.controls.map((line) => (
                        <li key={line} className={styles.controlItem}>
                          {line}
                        </li>
                      ))}
                    </ul>
                  </div>

                  <div className={styles.limitationLine}>
                    <span className={styles.limitationLabel}>Known boundary</span>
                    <p className={styles.limitationText}>{activeItem.limitation}</p>
                  </div>

                  <div className={styles.sheetFooter}>
                    <ul className={styles.pkgList} aria-label="Go packages">
                      {activeItem.packages.map((pkg) => (
                        <li key={pkg}>
                          <code className={styles.pkgCode}>{pkg}</code>
                        </li>
                      ))}
                    </ul>
                    <a
                      href={activeItem.sourceUrl}
                      className={styles.sourceLink}
                      target="_blank"
                      rel="noopener noreferrer"
                    >
                      <span>{activeItem.sourceLabel}</span>
                      <ArrowUpRight size={13} strokeWidth={1.5} aria-hidden="true" />
                    </a>
                  </div>
                </div>
              </m.div>
            )}
          </AnimatePresence>
        </div>

        {/* Compact horizontal non-goals disclosure strip */}
        <div className={styles.exclusions}>
          <span className={styles.exclusionsTitle}>Not built in today</span>
          <ul className={styles.exclusionsList}>
            {NOT_IMPLEMENTED_NOTES.map((note) => (
              <li key={note} className={styles.exclusionItem}>
                <Minus size={12} strokeWidth={1.75} className={styles.exclusionDash} aria-hidden="true" />
                <span>{note}</span>
              </li>
            ))}
          </ul>
        </div>
      </div>
    </SectionShell>
  );
}
