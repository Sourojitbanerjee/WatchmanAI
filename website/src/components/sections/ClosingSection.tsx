import { CONTRIBUTING_URL } from '../../data/documentation';
import { DOCS_URL, REPO_URL } from '../../data/navigation';
import { Button, Reveal, TextReveal } from '../ui';
import styles from './ClosingSection.module.css';

export function ClosingSection() {
  return (
    <section
      id="closing"
      aria-labelledby="closing-heading"
      className={`surface-deep section-rule-top ${styles.section}`}
    >
      <div className="container">
        <div className={styles.inner}>
          <div className={styles.boundaryRule} aria-hidden="true">
            <span className={styles.seam} />
            <span className={styles.seamMuted} />
          </div>

          <TextReveal
            as="h2"
            id="closing-heading"
            text="Build agents. Keep boundaries."
            className={styles.headline}
          />

          <Reveal delayIndex={1} offsetY={8}>
            <p className={styles.lead}>
              Watchman is open source under Apache-2.0. Read the code, check where the boundary stops, or help sharpen the next release.
            </p>
          </Reveal>

          <Reveal delayIndex={2} offsetY={8}>
            <div className={styles.actions}>
              <Button
                href={REPO_URL}
                variant="primary"
                target="_blank"
                rel="noopener noreferrer"
              >
                View on GitHub
              </Button>
              <Button
                href={DOCS_URL}
                variant="secondary"
                target="_blank"
                rel="noopener noreferrer"
              >
                Browse docs
              </Button>
              <Button
                href={CONTRIBUTING_URL}
                variant="quiet"
                target="_blank"
                rel="noopener noreferrer"
              >
                Contribute
              </Button>
            </div>
          </Reveal>
        </div>
      </div>
    </section>
  );
}
