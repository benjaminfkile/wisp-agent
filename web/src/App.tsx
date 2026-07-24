import { useCallback, useEffect, useState } from 'react'
import Alert from '@mui/material/Alert'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import CircularProgress from '@mui/material/CircularProgress'
import Container from '@mui/material/Container'
import Stack from '@mui/material/Stack'
import Typography from '@mui/material/Typography'
import { fetchConfig, fetchStatus, type Config, type Status } from './api'
import Dashboard from './Dashboard'
import OnboardingWizard from './OnboardingWizard'

export default function App() {
  const [status, setStatus] = useState<Status | null>(null)
  const [config, setConfig] = useState<Config | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)

  // Load both status and config. `config.hasHostToken` is the gate: while it is
  // false the agent is unconfigured and the onboarding wizard runs; once a token
  // is stored the gate flips and the wizard never shows again.
  const reload = useCallback(async () => {
    setLoading(true)
    try {
      const [s, c] = await Promise.all([fetchStatus(), fetchConfig()])
      setStatus(s)
      setConfig(c)
      setError(null)
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void reload()
  }, [reload])

  const needsOnboarding = config !== null && !config.hasHostToken
  const configured = Boolean(status && config && !needsOnboarding)

  return (
    <Container maxWidth={configured ? 'md' : 'sm'} sx={{ py: 6 }}>
      <Stack spacing={3}>
        <Typography variant="h4" component="h1">
          wisp-agent
        </Typography>

        {loading ? (
          <Card variant="outlined">
            <CardContent>
              <Stack direction="row" spacing={2} alignItems="center">
                <CircularProgress size={20} />
                <Typography>Loading…</Typography>
              </Stack>
            </CardContent>
          </Card>
        ) : error ? (
          <Alert severity="error">
            Could not reach the agent control API: {error}
          </Alert>
        ) : needsOnboarding && config ? (
          <OnboardingWizard config={config} onDone={() => void reload()} />
        ) : status && config ? (
          <Dashboard
            status={status}
            config={config}
            onReload={() => void reload()}
          />
        ) : null}
      </Stack>
    </Container>
  )
}
