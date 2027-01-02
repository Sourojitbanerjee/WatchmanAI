import { useState } from 'react';
import { Minus, Plus } from 'lucide-react';
import { cn } from '../../lib/cn';
import { SectionShell } from '../ui';
import styles from './FaqSection.module.css';

export interface FaqEntry {
  readonly id: string;
  readonly question: string;
  readonly answer: string;
}

/**
 * Plain-English FAQ entries mirrored identically in index.html JSON-LD FAQPage schema.
 */
export const FAQ_ITEMS: readonly FaqEntry[] = [
  {
    id: 'what-is-watchman',
    question: 'What is WatchmanAI in plain English?',
    answer:
      'WatchmanAI is a free security firewall for AI agents. You run it between your AI coding assistant or automation script and the internet so it can inspect requests, block leaked API keys or dangerous actions, and record signed proof of what happened.',
  },
  {
    id: 'supported-agents',
    question: 'Does it work with Claude Code, Cursor, and MCP servers?',
    answer:
      'Yes. You can launch CLI tools directly with watchman wrap -- claude, route Cursor, VS Code, Windsurf, or Python agents through the local HTTP/WebSocket proxy, and inspect MCP tool calls over stdio, HTTP/SSE, and WebSocket.',
  },
  {
    id: 'is-it-free',
    question: 'Is WatchmanAI really free and open source?',
    answer:
      'Yes. Every feature—including post-quantum signing, Merkle audit logs, Landlock/seccomp sandboxing, and the read-only evidence viewer—ships under the permissive Apache-2.0 license with no paid enterprise paywall or ELv2 restrictions.',
  },
  {
    id: 'how-it-stops-leaks',
    question: 'How does WatchmanAI stop API key leaks and prompt injections?',
    answer:
      'Before any request leaves your machine or reaches a tool, WatchmanAI decodes obfuscated text (like base64, hex, or hidden Unicode), unpacks nested zip/gzip/tar archives, and scans for API keys, canary tokens, cloud metadata SSRF attacks, and prompt-injection patterns.',
  },
  {
    id: 'why-post-quantum',
    question: 'Why does WatchmanAI include post-quantum cryptography?',
    answer:
      'Security logs are often stored for years. WatchmanAI combines classical cryptography (X25519 and Ed25519) with post-quantum algorithms (ML-KEM HPKE and pure-Go SLH-DSA-SHAKE-128f) so audit receipts stay protected even against future quantum computers.',
  },
  {
    id: 'can-agent-bypass',
    question: 'Can an AI agent bypass the firewall on its own?',
    answer:
      'By default, subprocesses inherit your host network unless you turn on OS isolation. To stop direct socket bypasses, enable sandbox.network_mode: deny, run watchman wrap with --landlock --seccomp on Linux (or Seatbelt on macOS), or pair it with a host firewall or Kubernetes NetworkPolicy.',
  },
];

export function FaqSection() {
  const [openId, setOpenId] = useState<string | null>(FAQ_ITEMS[0]?.id ?? null);

  return (
    <SectionShell
      id="faq"
      headingId="faq-heading"
      eyebrow="Common questions"
      title="Clear answers before"
      mutedTitle="you install."
      lead="No jargon required. Here is how WatchmanAI fits into your laptop, CI pipeline, or production cluster."
      surface="paper-2"
      ruleTop
      showSeam
    >
      <div className={styles.list}>
        {FAQ_ITEMS.map((item) => {
          const isOpen = openId === item.id;
          const panelId = `faq-panel-${item.id}`;
          const triggerId = `faq-trigger-${item.id}`;
          return (
            <div key={item.id} className={cn(styles.item, isOpen && styles.itemOpen)}>
              <h3 className={styles.questionHeading}>
                <button
                  id={triggerId}
                  type="button"
                  className={styles.trigger}
                  aria-expanded={isOpen}
                  aria-controls={panelId}
                  onClick={() => setOpenId(isOpen ? null : item.id)}
                >
                  <span className={styles.questionText}>{item.question}</span>
                  <span className={styles.iconBox} aria-hidden="true">
                    {isOpen ? (
                      <Minus size={16} strokeWidth={1.6} />
                    ) : (
                      <Plus size={16} strokeWidth={1.6} />
                    )}
                  </span>
                </button>
              </h3>
              {isOpen && (
                <section
                  id={panelId}
                  aria-labelledby={triggerId}
                  className={styles.answerWrap}
                >
                  <p className={styles.answer}>{item.answer}</p>
                </section>
              )}
            </div>
          );
        })}
      </div>
    </SectionShell>
  );
}
