import type { NetworkModeId } from '../../data/networkPaths';
import { cn } from '../../lib/cn';
import styles from './NetworkBoundaryDiagram.module.css';

interface NetworkBoundaryDiagramProps {
  mode: NetworkModeId;
}

export function NetworkBoundaryDiagram({ mode }: NetworkBoundaryDiagramProps) {
  const isMediated = mode === 'mediated';
  const isTls = mode === 'tls';
  const isBypass = mode === 'bypass';

  return (
    <div className={styles.frame}>
      <svg
        className={styles.svg}
        viewBox="0 0 960 320"
        role="img"
        aria-label="Network mediation topology contrasting mediated egress with DNS validation and pinned dialing, opaque CONNECT versus TLS interception, and direct unmediated subprocess sockets."
      >
        {/* Host / OS zone */}
        <rect x="16" y="34" width="668" height="270" rx="12" className={styles.zoneBoundary} />
        <text x="32" y="24" className={styles.zoneLabel}>
          Agent host (pair with OS firewall or Kubernetes NetworkPolicy to restrict direct egress)
        </text>

        {/* Agent / Subprocess */}
        <rect x="36" y="102" width="160" height="114" rx="8" className={styles.box} />
        <text x="52" y="132" className={styles.title}>Agent / child</text>
        <text x="52" y="156" className={styles.sub}>HTTP / WS / MCP</text>
        <text x="52" y="176" className={styles.sub}>or raw socket</text>
        <text x="52" y="198" className={styles.noteText}>Client process</text>

        {/* Watchman mediated lane */}
        <rect
          x="262"
          y="60"
          width="196"
          height="100"
          rx="8"
          className={cn(styles.box, isMediated && styles.boxAccent, isBypass && styles.boxDim)}
        />
        <text x="278" y="88" className={styles.title}>Watchman proxy</text>
        <text x="278" y="110" className={styles.sub}>URL, SSRF, DLP</text>
        <text x="278" y="128" className={styles.sub}>DNS + IP-pinned dial</text>
        <text x="278" y="148" className={isMediated ? styles.allowText : styles.noteText}>
          {isTls ? 'MITM optional (local CA)' : 'Policy and evidence'}
        </text>

        {/* Opaque CONNECT lane */}
        <rect
          x="498"
          y="60"
          width="164"
          height="100"
          rx="8"
          className={cn(styles.box, isTls && styles.boxWarn, isBypass && styles.boxDim)}
        />
        <text x="514" y="88" className={styles.title}>
          {isTls ? 'CONNECT check' : 'Destination gate'}
        </text>
        <text x="514" y="110" className={styles.sub}>
          {isTls ? 'Default: opaque' : 'ValidateDialTarget'}
        </text>
        <text x="514" y="128" className={styles.sub}>
          {isTls ? 'SNI + host + port' : 'Redirect pre-check'}
        </text>
        <text x="514" y="148" className={isTls ? styles.warnText : styles.noteText}>
          {isTls ? 'Inner bytes unread' : 'No env proxy chain'}
        </text>

        {/* Direct bypass lane */}
        <rect
          x="262"
          y="196"
          width="400"
          height="84"
          rx="8"
          className={cn(styles.box, isBypass && styles.boxBlock, !isBypass && styles.boxDim)}
        />
        <text x="280" y="224" className={styles.title}>Direct sockets and unsupported transports</text>
        <text x="280" y="246" className={styles.sub}>
          raw TCP, UDP, Unix sockets, DoH/DoT, h2c, HTTP/3 QUIC
        </text>
        <text x="280" y="266" className={isBypass ? styles.blockText : styles.noteText}>
          Unobserved by Watchman application proxy
        </text>

        {/* External destinations */}
        <rect x="748" y="60" width="192" height="100" rx="8" className={styles.box} />
        <text x="766" y="88" className={styles.title}>External APIs</text>
        <text x="766" y="110" className={styles.sub}>Public HTTPS / WSS</text>
        <text x="766" y="128" className={styles.sub}>MCP upstreams</text>
        <text x="766" y="148" className={styles.noteText}>Metadata IPs blocked</text>

        <rect
          x="748"
          y="196"
          width="192"
          height="84"
          rx="8"
          className={cn(styles.box, isBypass && styles.boxBlock)}
        />
        <text x="766" y="224" className={styles.title}>Unmediated host</text>
        <text x="766" y="246" className={styles.sub}>External destination</text>
        <text x="766" y="266" className={isBypass ? styles.blockText : styles.noteText}>
          Needs OS egress rule
        </text>

        {/* Connectors */}
        <line
          x1="196"
          y1="130"
          x2="256"
          y2="112"
          className={cn(styles.lineMediated, isBypass && styles.lineDim)}
        />
        <line
          x1="458"
          y1="110"
          x2="492"
          y2="110"
          className={cn(
            isTls ? styles.lineTls : styles.lineMediated,
            isBypass && styles.lineDim,
          )}
        />
        <line
          x1="662"
          y1="110"
          x2="742"
          y2="110"
          className={cn(
            isTls ? styles.lineTls : styles.lineMediated,
            isBypass && styles.lineDim,
          )}
        />

        {/* Bypass connector */}
        <path
          d="M 196 196 L 230 238 L 256 238"
          className={cn(styles.lineBypass, !isBypass && styles.lineDim)}
        />
        <line
          x1="662"
          y1="238"
          x2="742"
          y2="238"
          className={cn(styles.lineBypass, !isBypass && styles.lineDim)}
        />
      </svg>
    </div>
  );
}
