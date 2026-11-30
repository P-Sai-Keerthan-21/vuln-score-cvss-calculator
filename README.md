# VULN//SCORE

CVSS Vulnerability Assessment Calculator

### About

VULN//SCORE is a cybersecurity web application designed to assess software vulnerabilities using the Common Vulnerability Scoring System (CVSS). It supports both CVSS v4.0 and CVSS v3.1 scoring workflows alongside vulnerability metadata entry, technical analysis, local assessment history, and printable reporting.

### Features

- **CVSS v4.0 Calculator**: Interactive scoring across Base, Threat, Environmental, and Supplemental metric groups implementing FIRST CVSS v4.0 MacroVector lookup and interpolation.
- **CVSS v3.1 Calculator**: Interactive scoring across Base, Temporal, and Environmental metric groups using CVSS v3.1 equations.
- **Vulnerability Severity Classification**: Standardized severity badges (`None`, `Low`, `Medium`, `High`, `Critical`) and a 0.0–10.0 score scale bar.
- **CVSS Vector String Generation**: Real-time CVSS vector string generation, clipboard copy, and vector string parsing/import.
- **Vulnerability Analysis**: Technical exploitability breakdown, CIA boundary impact summary, severity rationale, organizational risk context, and metric-grounded remediation guidance.
- **Assessment History**: Persistent client-side storage (`localStorage`) with search, version/severity filtering, sorting, record inspection, reload-to-calculator, and JSON export.
- **Vulnerability Reports**: Structured printable assessment reports, plain-text summary copy, and JSON export for saved assessments or active calculator drafts.
- **CVSS Learning Guide**: Built-in reference covering CVSS fundamentals, metric categories, v3.1 vs. v4.0 differences, and links to official FIRST documentation.
- **Responsive Dashboard & Settings**: Summary dashboard with severity and status breakdowns, illustrative sample vulnerability presets, light/dark theme switching, and configurable organization/default standard preferences.

### Technologies

- **React 19** (`react`, `react-dom`)
- **TypeScript 5.8**
- **Vite** (`vite`, `@vitejs/plugin-react`)
- **Lucide React** (`lucide-react`)
- **esbuild & Node.js Test Runner** (`scripts/run-tests.mjs`, `vitest` configuration)
- **Web Storage API** (`localStorage` for client-side persistence)

### Installation

```bash
npm install
npm run dev
```

### Verification & Testing

```bash
npm run typecheck
npm test
```

### Build

```bash
npm run build
```

### Project Structure

```text
vuln-score-cvss-calculator/
├── index.html
├── package.json
├── package-lock.json
├── tsconfig.json
├── tsconfig.app.json
├── tsconfig.node.json
├── vite.config.ts
├── scripts/
│   └── run-tests.mjs
├── src/
│   ├── App.tsx
│   ├── main.tsx
│   ├── index.css
│   ├── components/
│   │   ├── ErrorBoundary.tsx
│   │   ├── ScoreScaleBar.tsx
│   │   ├── SeverityBadge.tsx
│   │   ├── Sidebar.tsx
│   │   └── Toast.tsx
│   ├── constants/
│   │   ├── cvss31Metrics.ts
│   │   ├── cvss40Metrics.ts
│   │   └── sampleVulnerabilities.ts
│   ├── engine/
│   │   ├── cvss31Engine.ts
│   │   ├── cvss40Engine.ts
│   │   ├── cvss40Lookup.ts
│   │   ├── vectorParser.ts
│   │   └── vulnerabilityAnalysis.ts
│   ├── pages/
│   │   ├── AnalysisPage.tsx
│   │   ├── CalculatorPage.tsx
│   │   ├── DashboardPage.tsx
│   │   ├── GuidePage.tsx
│   │   ├── HistoryPage.tsx
│   │   ├── ReportsPage.tsx
│   │   └── SettingsPage.tsx
│   ├── storage/
│   │   └── assessmentStorage.ts
│   ├── types/
│   │   └── cvss.ts
│   └── utils/
│       ├── reportGenerator.ts
│       └── validation.ts
└── tests/
    ├── cvss31.test.ts
    ├── cvss40.test.ts
    ├── node-test.d.ts
    └── vectorParser.test.ts
```

### Experiment Information

**Experiment 1:**

Design and Implementation of a CVSS-Based Vulnerability Assessment Calculator.

**Objective:**

To assess a given vulnerability using standardized CVSS scoring and determine its severity.
