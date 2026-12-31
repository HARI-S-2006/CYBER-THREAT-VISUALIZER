import React from 'react'
import ReactDOM from 'react-dom/client'
import { DashboardShell } from './components/DashboardShell'
import { ErrorBoundary } from './components/ErrorBoundary'
import './styles/globals.css'

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <ErrorBoundary>
      <DashboardShell />
    </ErrorBoundary>
  </React.StrictMode>
)