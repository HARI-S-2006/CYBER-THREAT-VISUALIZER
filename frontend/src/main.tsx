import React from 'react'
import ReactDOM from 'react-dom/client'
import { DashboardShell } from './components/DashboardShell'
import './styles/globals.css'

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <DashboardShell />
  </React.StrictMode>
)