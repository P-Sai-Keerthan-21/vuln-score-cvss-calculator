import React from 'react';

interface ErrorBoundaryState {
  hasError: boolean;
  error: Error | null;
}

export class ErrorBoundary extends React.Component<
  { children: React.ReactNode },
  ErrorBoundaryState
> {
  constructor(props: { children: React.ReactNode }) {
    super(props);
    this.state = { hasError: false, error: null };
  }

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return { hasError: true, error };
  }

  render() {
    if (this.state.hasError) {
      return (
        <div
          style={{
            minHeight: '100vh',
            backgroundColor: '#EAE8D9',
            color: '#292A24',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            padding: '24px',
            fontFamily: "'Inter', system-ui, sans-serif",
          }}
        >
          <div
            style={{
              maxWidth: '560px',
              width: '100%',
              backgroundColor: '#F9F7EC',
              border: '1px solid #DEDCCF',
              borderRadius: '20px',
              padding: '28px',
            }}
          >
            <div style={{ fontFamily: "'IBM Plex Mono', monospace", fontSize: '12px', color: '#7A3222', fontWeight: 600 }}>
              VULN//SCORE · RUNTIME ERROR
            </div>
            <h1 style={{ fontFamily: "'DM Serif Display', Georgia, serif", fontWeight: 400, margin: '8px 0 10px', fontSize: '26px' }}>
              Application Render Interrupted
            </h1>
            <p style={{ fontSize: '13.5px', color: '#77766C', margin: '0 0 14px' }}>
              An unexpected error occurred while rendering the interface. Check the details below or reset local session state.
            </p>
            <pre
              style={{
                backgroundColor: '#F1EFE2',
                border: '1px solid #DEDCCF',
                borderRadius: '12px',
                padding: '12px',
                fontSize: '12px',
                fontFamily: "'IBM Plex Mono', monospace",
                whiteSpace: 'pre-wrap',
                wordBreak: 'break-word',
                margin: '0 0 16px',
              }}
            >
              {this.state.error?.message || 'Unknown runtime error'}
            </pre>
            <button
              type="button"
              onClick={() => window.location.reload()}
              style={{
                padding: '8px 16px',
                borderRadius: '12px',
                border: 'none',
                backgroundColor: '#292A24',
                color: '#F9F7EC',
                cursor: 'pointer',
                fontSize: '13px',
                fontWeight: 500,
              }}
            >
              Reload Application
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}
