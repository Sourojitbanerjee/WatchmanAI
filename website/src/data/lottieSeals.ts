/**
 * Pure geometric Lottie v5.7.4 vector seal definitions for Watchman's verdict states.
 * Built around the Watchman `[ | ]` bracket mark with Trim Paths draw-on & crisp bezier easing.
 */

type ToneKey = 'block' | 'allow' | 'approve';

function hexToRgba01(hex: string): [number, number, number, number] {
  const clean = hex.replace('#', '');
  const r = parseInt(clean.slice(0, 2), 16) / 255;
  const g = parseInt(clean.slice(2, 4), 16) / 255;
  const b = parseInt(clean.slice(4, 6), 16) / 255;
  return [Number(r.toFixed(4)), Number(g.toFixed(4)), Number(b.toFixed(4)), 1];
}

function makeBracketGroup(
  name: string,
  vertices: [number, number][],
  color: [number, number, number, number],
  width: number,
  startFrame: number,
  endFrame: number,
) {
  return {
    ty: 'gr',
    nm: name,
    it: [
      {
        ind: 0,
        ty: 'sh',
        nm: `${name}-path`,
        ks: {
          a: 0,
          k: {
            i: vertices.map(() => [0, 0]),
            o: vertices.map(() => [0, 0]),
            v: vertices,
            c: false,
          },
        },
      },
      {
        ty: 'tm',
        nm: 'trim',
        s: { a: 0, k: 0 },
        e: {
          a: 1,
          k: [
            {
              i: { x: [0.22], y: [1] },
              o: { x: [0.36], y: [0] },
              t: startFrame,
              s: [0],
            },
            { t: endFrame, s: [100] },
          ],
        },
        o: { a: 0, k: 0 },
        m: 1,
      },
      {
        ty: 'st',
        nm: 'stroke',
        c: { a: 0, k: color },
        o: { a: 0, k: 100 },
        w: { a: 0, k: width },
        lc: 2,
        lj: 2,
      },
      {
        ty: 'tr',
        p: { a: 0, k: [0, 0] },
        a: { a: 0, k: [0, 0] },
        s: { a: 0, k: [100, 100] },
        r: { a: 0, k: 0 },
        o: { a: 0, k: 100 },
      },
    ],
  };
}

export function buildWatchmanSealData(tone: ToneKey): Record<string, unknown> {
  const accentHex =
    tone === 'block' ? '#c48890' : tone === 'allow' ? '#89aa9e' : '#94aec9';
  const accent = hexToRgba01(accentHex);
  const frameWhite: [number, number, number, number] = [0.95, 0.96, 0.98, 1];

  const outerBrackets = [
    makeBracketGroup('left-bracket', [[-10, -13], [-17, -13], [-17, 13], [-10, 13]], frameWhite, 2.2, 0, 16),
    makeBracketGroup('right-bracket', [[10, -13], [17, -13], [17, 13], [10, 13]], frameWhite, 2.2, 0, 16),
  ];

  const innerGlyph =
    tone === 'block'
      ? [
          makeBracketGroup('block-a', [[-5.5, -5.5], [5.5, 5.5]], accent, 2.6, 10, 24),
          makeBracketGroup('block-b', [[5.5, -5.5], [-5.5, 5.5]], accent, 2.6, 14, 28),
        ]
      : tone === 'allow'
        ? [
            makeBracketGroup('check', [[-7, 0.5], [-2, 6], [7.5, -5.5]], accent, 2.6, 10, 26),
          ]
        : [
            makeBracketGroup('seam', [[0, -8], [0, 1.5]], accent, 2.4, 10, 22),
            makeBracketGroup('dot', [[0, 6.2], [0, 6.4]], accent, 3.2, 20, 26),
          ];

  const ringLayer = {
    ddd: 0,
    ind: 2,
    ty: 4,
    nm: 'aperture-ring',
    sr: 1,
    ks: {
      o: { a: 0, k: tone === 'approve' ? 58 : 26 },
      r: {
        a: tone === 'approve' ? 1 : 0,
        k:
          tone === 'approve'
            ? [
                { t: 0, s: [0] },
                { t: 120, s: [360] },
              ]
            : 0,
      },
      p: { a: 0, k: [24, 24, 0] },
      a: { a: 0, k: [0, 0, 0] },
      s: {
        a: 1,
        k: [
          {
            i: { x: [0.22], y: [1] },
            o: { x: [0.36], y: [0] },
            t: 0,
            s: [72, 72, 100],
          },
          { t: 26, s: [100, 100, 100] },
        ],
      },
    },
    ao: 0,
    shapes: [
      {
        ty: 'gr',
        nm: 'ring',
        it: [
          {
            d: 1,
            ty: 'el',
            s: { a: 0, k: [38, 38] },
            p: { a: 0, k: [0, 0] },
            nm: 'ellipse',
          },
          {
            ty: 'st',
            c: { a: 0, k: accent },
            o: { a: 0, k: 100 },
            w: { a: 0, k: 1.5 },
            lc: 2,
            lj: 2,
            ...(tone === 'approve'
              ? {
                  d: [
                    { n: 'd', nm: 'dash', v: { a: 0, k: 10 } },
                    { n: 'g', nm: 'gap', v: { a: 0, k: 8 } },
                  ],
                }
              : {}),
          },
          {
            ty: 'tr',
            p: { a: 0, k: [0, 0] },
            a: { a: 0, k: [0, 0] },
            s: { a: 0, k: [100, 100] },
            r: { a: 0, k: 0 },
            o: { a: 0, k: 100 },
          },
        ],
      },
    ],
    ip: 0,
    op: 120,
    st: 0,
  };

  return {
    v: '5.7.4',
    fr: 60,
    ip: 0,
    op: tone === 'approve' ? 120 : 48,
    w: 48,
    h: 48,
    nm: `watchman-seal-${tone}`,
    ddd: 0,
    assets: [],
    layers: [
      {
        ddd: 0,
        ind: 1,
        ty: 4,
        nm: 'seal-glyph',
        sr: 1,
        ks: {
          o: { a: 0, k: 100 },
          r: { a: 0, k: 0 },
          p: { a: 0, k: [24, 24, 0] },
          a: { a: 0, k: [0, 0, 0] },
          s: { a: 0, k: [100, 100, 100] },
        },
        ao: 0,
        shapes: [...outerBrackets, ...innerGlyph],
        ip: 0,
        op: 120,
        st: 0,
      },
      ringLayer,
    ],
  };
}
