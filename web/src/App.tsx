import { useEffect, useState } from 'react'
import Alert from '@mui/material/Alert'
import Box from '@mui/material/Box'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Chip from '@mui/material/Chip'
import CircularProgress from '@mui/material/CircularProgress'
import Container from '@mui/material/Container'
import Stack from '@mui/material/Stack'
import Typography from '@mui/material/Typography'
import { fetchStatus, type ConnectionStatus, type Status } from './api'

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

export default function App() {
  const [status, setStatus] = useState<Status | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    let cancelled = false
    fetchStatus()
      .then((s) => {
        if (!cancelled) {
          setStatus(s)
          setError(null)
        }
      })
      .catch((e: unknown) => {
        if (!cancelled) {
          setError(e instanceof Error ? e.message : String(e))
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [])

  return (
    <Container maxWidth="sm" sx={{ py: 6 }}>
      <Stack spacing={3}>
        <Typography variant="h4" component="h1">
          wisp-agent
        </Typography>

        <Card variant="outlined">
          <CardContent>
            {loading ? (
              <Stack direction="row" spacing={2} alignItems="center">
                <CircularProgress size={20} />
                <Typography>Loading status…</Typography>
              </Stack>
            ) : error ? (
              <Alert severity="error">
                Could not reach the agent control API: {error}
              </Alert>
            ) : status ? (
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
            ) : null}
          </CardContent>
        </Card>
      </Stack>
    </Container>
  )
}
