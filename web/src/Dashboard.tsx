import { useCallback, useEffect, useRef, useState } from 'react'
import Alert from '@mui/material/Alert'
import Box from '@mui/material/Box'
import Button from '@mui/material/Button'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Chip from '@mui/material/Chip'
import CircularProgress from '@mui/material/CircularProgress'
import Dialog from '@mui/material/Dialog'
import DialogActions from '@mui/material/DialogActions'
import DialogContent from '@mui/material/DialogContent'
import DialogContentText from '@mui/material/DialogContentText'
import DialogTitle from '@mui/material/DialogTitle'
import Divider from '@mui/material/Divider'
import FormControlLabel from '@mui/material/FormControlLabel'
import Stack from '@mui/material/Stack'
import Switch from '@mui/material/Switch'
import TextField from '@mui/material/TextField'
import Typography from '@mui/material/Typography'
import {
  connect,
  deregister,
  disconnect,
  fetchHost,
  fetchLeases,
  fetchStatus,
  postConfig,
  stopAllLeases,
  stopLease,
  type Config,
  type ConnectionStatus,
  type HostInfo,
  type LeaseInfo,
  type Status,
} from './api'
import { formatStartedAt, ttlRemaining } from './format'

// How often the running-leases list refreshes while the tab is visible. Polling
// stops entirely when the tab is hidden (document.hidden) and resumes on return.
const LEASE_POLL_MS = 4000

// --- status header -------------------------------------------------------------

/** The operator-facing state label + chip color for a raw connection status. */
export function connectionLabel(status: ConnectionStatus): {
  label: string
  color: 'default' | 'success' | 'warning' | 'error'
} {
  switch (status) {
    case 'online':
      return { label: 'Online', color: 'success' }
    case 'connecting':
      return { label: 'Connecting', color: 'warning' }
    case 'error':
      return { label: 'Error', color: 'error' }
    default:
      return { label: 'Paused', color: 'default' }
  }
}

/** Whether the tunnel is up (or coming up) — drives the on/off toggle position. */
function isActive(status: ConnectionStatus): boolean {
  return status === 'online' || status === 'connecting'
}

function Field({ label, value }: { label: string; value: string }) {
  return (
    <Box>
      <Typography variant="caption" color="text.secondary" component="div">
        {label}
      </Typography>
      <Typography
        variant="body1"
        component="div"
        sx={{ wordBreak: 'break-all' }}
      >
        {value || '—'}
      </Typography>
    </Box>
  )
}

export function StatusHeader({ status }: { status: Status }) {
  const { label, color } = connectionLabel(status.connection.status)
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
              Status
            </Typography>
            <Chip label={label} color={color} size="small" variant="filled" />
          </Stack>
          <Stack direction="row" spacing={4} flexWrap="wrap" useFlexGap>
            <Field label="Host" value={status.hostName} />
            <Field label="Manager" value={status.managerUrl} />
          </Stack>
          {status.connection.lastError && (
            <Alert severity="error" variant="outlined">
              {status.connection.lastError}
            </Alert>
          )}
        </Stack>
      </CardContent>
    </Card>
  )
}

// --- running-now lease list ----------------------------------------------------

export function LeaseList({
  leases,
  now,
  onStop,
}: {
  leases: LeaseInfo[]
  now: number
  onStop?: (lease: LeaseInfo) => void
}) {
  if (leases.length === 0) {
    return (
      <Typography color="text.secondary">
        No one is using your machine right now.
      </Typography>
    )
  }
  return (
    <Stack divider={<Divider flexItem />} spacing={2}>
      {leases.map((lease) => (
        <Stack
          key={lease.leaseId}
          direction="row"
          spacing={2}
          alignItems="center"
          justifyContent="space-between"
        >
          <Box sx={{ minWidth: 0 }}>
            <Typography sx={{ wordBreak: 'break-all' }}>
              {lease.image || '(default image)'}
            </Typography>
            <Stack
              direction="row"
              spacing={1}
              alignItems="center"
              flexWrap="wrap"
              useFlexGap
              sx={{ mt: 0.5 }}
            >
              <Chip
                label={lease.isolation || 'default isolation'}
                size="small"
                variant="outlined"
              />
              <Typography variant="caption" color="text.secondary">
                started {formatStartedAt(lease.startedAt)}
              </Typography>
              <Typography variant="caption" color="text.secondary">
                · TTL {ttlRemaining(lease.expiresAt, now)}
              </Typography>
            </Stack>
          </Box>
          {onStop && (
            <Button
              color="error"
              size="small"
              variant="outlined"
              onClick={() => onStop(lease)}
            >
              Stop
            </Button>
          )}
        </Stack>
      ))}
    </Stack>
  )
}

// --- host identity card --------------------------------------------------------

export function HostCard({ host }: { host: HostInfo }) {
  return (
    <Card variant="outlined">
      <CardContent>
        <Stack spacing={2}>
          <Typography variant="overline" color="text.secondary">
            This host
          </Typography>
          <Stack direction="row" spacing={4} flexWrap="wrap" useFlexGap>
            <Field label="Name" value={host.hostName} />
            <Field label="Host id" value={host.hostId} />
            <Field
              label="Container OS"
              value={host.containerOs || 'unknown'}
            />
          </Stack>
          <Box>
            <Typography variant="caption" color="text.secondary" component="div">
              Isolation levels
            </Typography>
            <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap>
              {host.isolationLevels.length > 0 ? (
                host.isolationLevels.map((iso) => (
                  <Chip
                    key={iso}
                    label={
                      iso === host.defaultIsolation ? `${iso} (default)` : iso
                    }
                    size="small"
                    variant="outlined"
                  />
                ))
              ) : (
                <Typography variant="body2" color="text.secondary">
                  —
                </Typography>
              )}
            </Stack>
          </Box>
          <Box>
            <Typography variant="caption" color="text.secondary" component="div">
              Images
            </Typography>
            <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap>
              {host.images.length > 0 ? (
                host.images.map((img) => (
                  <Chip
                    key={img}
                    label={img === host.defaultImage ? `${img} (default)` : img}
                    size="small"
                    variant="outlined"
                  />
                ))
              ) : (
                <Typography variant="body2" color="text.secondary">
                  —
                </Typography>
              )}
            </Stack>
          </Box>
          {!host.wisp.reachable && (
            <Alert severity="warning" variant="outlined">
              Local wisp is unreachable
              {host.wisp.error ? ` — ${host.wisp.error}` : ''}. Capabilities may
              be incomplete.
            </Alert>
          )}
        </Stack>
      </CardContent>
    </Card>
  )
}

// --- confirm dialog ------------------------------------------------------------

interface Confirm {
  title: string
  body: string
  confirmLabel: string
  action: () => Promise<void>
}

// --- dashboard -----------------------------------------------------------------

interface Props {
  /** The initial status (already loaded by the gate). */
  status: Status
  /** The initial config (used to prefill Settings). */
  config: Config
  /** Re-gate the app (e.g. after de-register flips hasHostToken back to false). */
  onReload: () => void
}

export default function Dashboard({ status, config, onReload }: Props) {
  const [conn, setConn] = useState(status.connection.status)
  const [managerUrl, setManagerUrl] = useState(status.managerUrl)
  const [hostName, setHostName] = useState(status.hostName)

  const [leases, setLeases] = useState<LeaseInfo[]>([])
  const [now, setNow] = useState(() => Date.parse(status.connection.since) || 0)

  const [host, setHost] = useState<HostInfo | null>(null)

  const [toggling, setToggling] = useState(false)
  const [error, setError] = useState<string | null>(null)

  // Settings form.
  const [cfgManagerUrl, setCfgManagerUrl] = useState(config.managerUrl)
  const [cfgWispUrl, setCfgWispUrl] = useState(config.wispUrl)
  const [cfgHostName, setCfgHostName] = useState(config.hostName)
  const [savingConfig, setSavingConfig] = useState(false)
  const [savedNote, setSavedNote] = useState(false)

  const [confirm, setConfirm] = useState<Confirm | null>(null)
  const [confirmBusy, setConfirmBusy] = useState(false)

  // Poll the active-lease list while the tab is visible; refetch status too so
  // the header/toggle reflect the live connection. `document.hidden` gates the
  // interval: it is cleared when the tab hides and re-armed on return.
  const refreshLeases = useCallback(async () => {
    try {
      const [ls, s] = await Promise.all([fetchLeases(), fetchStatus()])
      setLeases(ls)
      setConn(s.connection.status)
      setManagerUrl(s.managerUrl)
      setHostName(s.hostName)
      setNow(Date.now())
    } catch {
      // A transient poll failure is non-fatal; the next tick retries.
    }
  }, [])

  const timer = useRef<ReturnType<typeof setInterval> | null>(null)
  useEffect(() => {
    function start() {
      if (timer.current !== null) return
      void refreshLeases()
      timer.current = setInterval(() => void refreshLeases(), LEASE_POLL_MS)
    }
    function stop() {
      if (timer.current !== null) {
        clearInterval(timer.current)
        timer.current = null
      }
    }
    function onVisibility() {
      if (document.hidden) {
        stop()
      } else {
        start()
      }
    }
    if (!document.hidden) {
      start()
    }
    document.addEventListener('visibilitychange', onVisibility)
    return () => {
      document.removeEventListener('visibilitychange', onVisibility)
      stop()
    }
  }, [refreshLeases])

  // Load the host identity card once.
  const reloadHost = useCallback(async () => {
    try {
      setHost(await fetchHost())
    } catch {
      // Leave the card absent on failure; the status header still shows.
    }
  }, [])
  useEffect(() => {
    void reloadHost()
  }, [reloadHost])

  async function toggleConnection() {
    setToggling(true)
    setError(null)
    try {
      const next = isActive(conn) ? await disconnect() : await connect()
      setConn(next.status)
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setToggling(false)
    }
  }

  async function saveConfig() {
    setSavingConfig(true)
    setSavedNote(false)
    setError(null)
    try {
      await postConfig({
        managerUrl: cfgManagerUrl.trim(),
        wispUrl: cfgWispUrl.trim(),
        hostName: cfgHostName.trim(),
      })
      setSavedNote(true)
      await refreshLeases()
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setSavingConfig(false)
    }
  }

  // Run a confirmed action, surfacing failures inline and closing on success.
  async function runConfirmed() {
    if (!confirm) return
    setConfirmBusy(true)
    setError(null)
    try {
      await confirm.action()
      setConfirm(null)
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setConfirmBusy(false)
    }
  }

  const active = isActive(conn)

  return (
    <Stack spacing={3}>
      {error && <Alert severity="error">{error}</Alert>}

      <StatusHeader
        status={{
          ...status,
          connection: { ...status.connection, status: conn },
          managerUrl,
          hostName,
        }}
      />

      {/* On/Off control */}
      <Card variant="outlined">
        <CardContent>
          <Stack
            direction="row"
            spacing={2}
            alignItems="center"
            justifyContent="space-between"
          >
            <Box>
              <Typography variant="subtitle1">
                {active ? 'Your machine is available' : 'Your machine is paused'}
              </Typography>
              <Typography variant="body2" color="text.secondary">
                {active
                  ? 'The agent is connected to the manager.'
                  : 'Turn on to let the manager place work here.'}
              </Typography>
            </Box>
            <FormControlLabel
              sx={{ mr: 0 }}
              label={active ? 'On' : 'Off'}
              labelPlacement="start"
              control={
                <Switch
                  checked={active}
                  onChange={() => void toggleConnection()}
                  disabled={toggling}
                  inputProps={{ 'aria-label': 'connection toggle' }}
                />
              }
            />
          </Stack>
        </CardContent>
      </Card>

      {/* Running now + kill controls */}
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
                Running now
              </Typography>
              {leases.length > 0 && (
                <Button
                  color="error"
                  size="small"
                  onClick={() =>
                    setConfirm({
                      title: 'Stop everything?',
                      body: `This stops all ${leases.length} running lease(s) on this host.`,
                      confirmLabel: 'Stop everything',
                      action: async () => {
                        await stopAllLeases()
                        await refreshLeases()
                      },
                    })
                  }
                >
                  Stop everything
                </Button>
              )}
            </Stack>
            <LeaseList
              leases={leases}
              now={now}
              onStop={(lease) =>
                setConfirm({
                  title: 'Stop this lease?',
                  body: `Stop lease ${lease.leaseId}? The container is released and the manager is notified.`,
                  confirmLabel: 'Stop lease',
                  action: async () => {
                    await stopLease(lease.leaseId)
                    await refreshLeases()
                  },
                })
              }
            />
          </Stack>
        </CardContent>
      </Card>

      {/* This host */}
      {host && <HostCard host={host} />}

      {/* Settings */}
      <Card variant="outlined">
        <CardContent>
          <Stack spacing={2}>
            <Typography variant="overline" color="text.secondary">
              Settings
            </Typography>
            <TextField
              label="Manager URL"
              value={cfgManagerUrl}
              onChange={(e) => {
                setCfgManagerUrl(e.target.value)
                setSavedNote(false)
              }}
              fullWidth
            />
            <TextField
              label="Local wisp URL"
              value={cfgWispUrl}
              onChange={(e) => {
                setCfgWispUrl(e.target.value)
                setSavedNote(false)
              }}
              fullWidth
            />
            <TextField
              label="Host name"
              value={cfgHostName}
              onChange={(e) => {
                setCfgHostName(e.target.value)
                setSavedNote(false)
              }}
              fullWidth
            />
            {savedNote && <Alert severity="success">Settings saved.</Alert>}
            <Stack
              direction="row"
              spacing={2}
              justifyContent="space-between"
              flexWrap="wrap"
              useFlexGap
            >
              <Button
                variant="contained"
                onClick={() => void saveConfig()}
                disabled={savingConfig}
                startIcon={
                  savingConfig ? <CircularProgress size={16} /> : undefined
                }
              >
                Save settings
              </Button>
              <Stack direction="row" spacing={2}>
                <Button
                  color="warning"
                  onClick={() =>
                    setConfirm({
                      title: 'Disconnect this host?',
                      body: 'The agent pauses and stops accepting work until you turn it back on. Its registration is kept.',
                      confirmLabel: 'Disconnect',
                      action: async () => {
                        const next = await disconnect()
                        setConn(next.status)
                      },
                    })
                  }
                >
                  Disconnect
                </Button>
                <Button
                  color="error"
                  onClick={() =>
                    setConfirm({
                      title: 'Sever this host?',
                      body: 'This de-registers the host: the agent disconnects and forgets its token. You will need to onboard again to reconnect.',
                      confirmLabel: 'Sever',
                      action: async () => {
                        await deregister()
                        onReload()
                      },
                    })
                  }
                >
                  Sever
                </Button>
              </Stack>
            </Stack>
          </Stack>
        </CardContent>
      </Card>

      <Dialog open={confirm !== null} onClose={() => setConfirm(null)}>
        <DialogTitle>{confirm?.title}</DialogTitle>
        <DialogContent>
          <DialogContentText>{confirm?.body}</DialogContentText>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setConfirm(null)} disabled={confirmBusy}>
            Cancel
          </Button>
          <Button
            color="error"
            variant="contained"
            onClick={() => void runConfirmed()}
            disabled={confirmBusy}
            startIcon={confirmBusy ? <CircularProgress size={16} /> : undefined}
          >
            {confirm?.confirmLabel}
          </Button>
        </DialogActions>
      </Dialog>
    </Stack>
  )
}
