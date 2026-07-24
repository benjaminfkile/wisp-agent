import { useCallback, useEffect, useState } from 'react'
import Alert from '@mui/material/Alert'
import Box from '@mui/material/Box'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Chip from '@mui/material/Chip'
import CircularProgress from '@mui/material/CircularProgress'
import Container from '@mui/material/Container'
import Stack from '@mui/material/Stack'
import Typography from '@mui/material/Typography'
import {
  fetchConfig,
  fetchStatus,
  type Config,
  type ConnectionStatus,
  type Status,
} from './api'
import OnboardingWizard from './OnboardingWizard'

const STATUS_COLOR: Record<
  ConnectionStatus,
  'default' | 'success' | 'warning' | 'error'
> = {
  disconnected: 'default',
  connecting: 'warning',
  online: 'success',
  error: 'error',
}

function StatusChip({ status }: { status: ConnectionStatus }) {
  return (
    <Chip
      label={status}
      color={STATUS_COLOR[status] ?? 'default'}
      size="small"
      variant="filled"
    />
  )
}

function Field({ label, value }: { label: string; value: string }) {
  return (
    <Box>
      <Typography variant="caption" color="text.secondary" component="div">
        {label}
      </Typography>
      <Typography variant="body1" component="div" sx={{ wordBreak: 'break-all' }}>
        {value || '—'}
      </Typography>
    </Box>
  )
}

function StatusView({ status }: { status: Status }) {
  return (
    <Card variant="outlined">
      <CardContent>
        <Stack spacing={2}>
          <Stack
            direction="row"
            spacing={1}
            alignItems="center"
            justifyContent="space-between"
          >
            <Typography variant="overline" color="text.secondary">
              Connection
            </Typography>
            <StatusChip status={status.connection.status} />
          </Stack>
          <Field label="Manager URL" value={status.managerUrl} />
          <Field label="Host" value={status.hostName} />
          <Field
            label="Local wisp"
            value={
              status.wisp.url
                ? `${status.wisp.url} — ${
                    status.wisp.reachable ? 'reachable' : 'unreachable'
                  }`
                : 'not configured'
            }
          />
        </Stack>
      </CardContent>
    </Card>
  )
}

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

  return (
    <Container maxWidth="sm" sx={{ py: 6 }}>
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
        ) : status ? (
          <StatusView status={status} />
        ) : null}
      </Stack>
    </Container>
  )
}
