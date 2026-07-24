import { useState } from 'react'
import Alert from '@mui/material/Alert'
import Box from '@mui/material/Box'
import Button from '@mui/material/Button'
import Card from '@mui/material/Card'
import CardContent from '@mui/material/CardContent'
import Chip from '@mui/material/Chip'
import CircularProgress from '@mui/material/CircularProgress'
import Collapse from '@mui/material/Collapse'
import FormControlLabel from '@mui/material/FormControlLabel'
import Link from '@mui/material/Link'
import Radio from '@mui/material/Radio'
import RadioGroup from '@mui/material/RadioGroup'
import Stack from '@mui/material/Stack'
import Step from '@mui/material/Step'
import StepLabel from '@mui/material/StepLabel'
import Stepper from '@mui/material/Stepper'
import TextField from '@mui/material/TextField'
import Typography from '@mui/material/Typography'
import {
  checkManager,
  connect,
  connectHost,
  postConfig,
  type Config,
  type ConnectMethod,
  type ManagerCheck,
} from './api'
import {
  validateApiKey,
  validateHostToken,
  validateManagerUrl,
  validateWispUrl,
} from './validate'

// The default local wisp broker base — the same built-in default the Go config
// uses (config.DefaultWispURL). Prefilled into the Advanced step.
const DEFAULT_WISP_URL = 'http://127.0.0.1:8080'

const STEPS = ['Manager URL', 'Connect this host', 'Local wisp']

interface Props {
  /** The current secret-free config, used to prefill fields. */
  config: Config
  /** Called after the tunnel connect succeeds; the parent then re-gates on status. */
  onDone: () => void
}

export default function OnboardingWizard({ config, onDone }: Props) {
  const [activeStep, setActiveStep] = useState(0)
  const [busy, setBusy] = useState(false)
  // The inline API error for the current step, cleared on any edit or step change.
  const [apiError, setApiError] = useState<string | null>(null)

  // Step 1 — manager URL.
  const [managerUrl, setManagerUrl] = useState(config.managerUrl)
  const [managerFieldError, setManagerFieldError] = useState<string | null>(null)
  const [checking, setChecking] = useState(false)
  const [checkResult, setCheckResult] = useState<ManagerCheck | null>(null)

  // Step 2 — connect this host.
  const [method, setMethod] = useState<ConnectMethod>('apiKey')
  const [apiKey, setApiKey] = useState('')
  const [hostName, setHostName] = useState(config.hostName)
  const [label, setLabel] = useState('')
  const [hostToken, setHostToken] = useState('')
  const [connectFieldError, setConnectFieldError] = useState<string | null>(null)
  const [registeredHostId, setRegisteredHostId] = useState<string | null>(null)

  // Step 3 — local wisp (Advanced).
  const [advancedOpen, setAdvancedOpen] = useState(false)
  const [wispUrl, setWispUrl] = useState(config.wispUrl || DEFAULT_WISP_URL)
  const [wispToken, setWispToken] = useState('')
  const [wispFieldError, setWispFieldError] = useState<string | null>(null)

  function clearApiError() {
    if (apiError) setApiError(null)
  }

  async function runCheck() {
    const fieldErr = validateManagerUrl(managerUrl)
    setManagerFieldError(fieldErr)
    if (fieldErr) {
      setCheckResult(null)
      return
    }
    setChecking(true)
    setCheckResult(null)
    try {
      setCheckResult(await checkManager(managerUrl))
    } finally {
      setChecking(false)
    }
  }

  // Step 1 → persist the manager URL, then advance.
  async function submitManager() {
    const fieldErr = validateManagerUrl(managerUrl)
    setManagerFieldError(fieldErr)
    if (fieldErr) return
    setBusy(true)
    setApiError(null)
    try {
      await postConfig({ managerUrl: managerUrl.trim() })
      setActiveStep(1)
    } catch (e) {
      setApiError(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(false)
    }
  }

  // Step 2 → register with an API key or store a pasted token, then advance.
  async function submitConnect() {
    const fieldErr =
      method === 'apiKey' ? validateApiKey(apiKey) : validateHostToken(hostToken)
    setConnectFieldError(fieldErr)
    if (fieldErr) return
    setBusy(true)
    setApiError(null)
    try {
      const result = await connectHost({
        method,
        apiKey,
        name: hostName.trim() || undefined,
        label: label.trim() || undefined,
        hostToken,
      })
      setRegisteredHostId(result?.hostId ?? null)
      setActiveStep(2)
    } catch (e) {
      setApiError(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(false)
    }
  }

  // Step 3 → persist wisp settings, then connect the tunnel and leave the wizard.
  async function finish() {
    const fieldErr = validateWispUrl(wispUrl)
    setWispFieldError(fieldErr)
    if (fieldErr) return
    setBusy(true)
    setApiError(null)
    try {
      await postConfig({
        wispUrl: wispUrl.trim() || DEFAULT_WISP_URL,
        wispToken,
      })
      await connect()
      onDone()
    } catch (e) {
      setApiError(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(false)
    }
  }

  function back() {
    setApiError(null)
    setActiveStep((s) => Math.max(0, s - 1))
  }

  return (
    <Card variant="outlined">
      <CardContent>
        <Stack spacing={3}>
          <Typography variant="body2" color="text.secondary">
            This host isn’t connected yet. These steps configure the agent and
            connect it to your manager.
          </Typography>

          <Stepper activeStep={activeStep} alternativeLabel>
            {STEPS.map((label) => (
              <Step key={label}>
                <StepLabel>{label}</StepLabel>
              </Step>
            ))}
          </Stepper>

          {apiError && <Alert severity="error">{apiError}</Alert>}

          {activeStep === 0 && (
            <Stack spacing={2}>
              <Typography variant="subtitle1">Where is your manager?</Typography>
              <TextField
                label="Manager URL"
                placeholder="wss://manager.example.com/agent"
                value={managerUrl}
                onChange={(e) => {
                  setManagerUrl(e.target.value)
                  setManagerFieldError(null)
                  setCheckResult(null)
                  clearApiError()
                }}
                error={Boolean(managerFieldError)}
                helperText={
                  managerFieldError ??
                  'The Wisper tunnel endpoint. Accepts ws(s):// or http(s)://.'
                }
                fullWidth
                autoFocus
              />
              <Stack direction="row" spacing={2} alignItems="center">
                <Button
                  variant="outlined"
                  onClick={runCheck}
                  disabled={checking || busy}
                  startIcon={
                    checking ? <CircularProgress size={16} /> : undefined
                  }
                >
                  Check
                </Button>
                {checkResult &&
                  (checkResult.reachable ? (
                    <Chip label="reachable" color="success" size="small" />
                  ) : (
                    <Chip
                      label={`unreachable${
                        checkResult.error ? ` — ${checkResult.error}` : ''
                      }`}
                      color="error"
                      size="small"
                    />
                  ))}
              </Stack>
            </Stack>
          )}

          {activeStep === 1 && (
            <Stack spacing={2}>
              <Typography variant="subtitle1">Connect this host</Typography>
              <RadioGroup
                value={method}
                onChange={(e) => {
                  setMethod(e.target.value as ConnectMethod)
                  setConnectFieldError(null)
                  clearApiError()
                }}
              >
                <FormControlLabel
                  value="apiKey"
                  control={<Radio />}
                  label="Sign in with an API key (recommended)"
                />
                <FormControlLabel
                  value="token"
                  control={<Radio />}
                  label="I already have an agent token"
                />
              </RadioGroup>

              {method === 'apiKey' ? (
                <Stack spacing={2}>
                  <TextField
                    label="API key"
                    value={apiKey}
                    onChange={(e) => {
                      setApiKey(e.target.value)
                      setConnectFieldError(null)
                      clearApiError()
                    }}
                    error={Boolean(connectFieldError)}
                    helperText={
                      connectFieldError ??
                      'The agent self-registers with the manager and stores its token.'
                    }
                    type="password"
                    fullWidth
                    autoFocus
                  />
                  <TextField
                    label="Host name (optional)"
                    value={hostName}
                    onChange={(e) => setHostName(e.target.value)}
                    fullWidth
                  />
                  <TextField
                    label="Label (optional)"
                    value={label}
                    onChange={(e) => setLabel(e.target.value)}
                    fullWidth
                  />
                </Stack>
              ) : (
                <TextField
                  label="Agent token"
                  value={hostToken}
                  onChange={(e) => {
                    setHostToken(e.target.value)
                    setConnectFieldError(null)
                    clearApiError()
                  }}
                  error={Boolean(connectFieldError)}
                  helperText={
                    connectFieldError ??
                    'Paste the agent token issued for this host.'
                  }
                  type="password"
                  fullWidth
                  autoFocus
                />
              )}
            </Stack>
          )}

          {activeStep === 2 && (
            <Stack spacing={2}>
              <Typography variant="subtitle1">Almost done</Typography>
              {registeredHostId && (
                <Alert severity="success">
                  Host registered — id <strong>{registeredHostId}</strong>
                </Alert>
              )}
              <Typography variant="body2" color="text.secondary">
                The agent bridges to a local wisp broker. The defaults work for a
                standard local install; open Advanced only if yours differs.
              </Typography>
              <Link
                component="button"
                type="button"
                underline="hover"
                onClick={() => setAdvancedOpen((o) => !o)}
                sx={{ alignSelf: 'flex-start' }}
              >
                {advancedOpen ? 'Hide advanced' : 'Advanced'}
              </Link>
              <Collapse in={advancedOpen} unmountOnExit>
                <Stack spacing={2}>
                  <TextField
                    label="Local wisp URL"
                    value={wispUrl}
                    onChange={(e) => {
                      setWispUrl(e.target.value)
                      setWispFieldError(null)
                      clearApiError()
                    }}
                    error={Boolean(wispFieldError)}
                    helperText={
                      wispFieldError ?? `Defaults to ${DEFAULT_WISP_URL}.`
                    }
                    fullWidth
                  />
                  <TextField
                    label="wisp app token (optional)"
                    value={wispToken}
                    onChange={(e) => {
                      setWispToken(e.target.value)
                      clearApiError()
                    }}
                    type="password"
                    fullWidth
                  />
                </Stack>
              </Collapse>
            </Stack>
          )}

          <Box>
            <Stack direction="row" spacing={2} justifyContent="flex-end">
              <Button onClick={back} disabled={activeStep === 0 || busy}>
                Back
              </Button>
              {activeStep === 0 && (
                <Button
                  variant="contained"
                  onClick={submitManager}
                  disabled={busy}
                  startIcon={busy ? <CircularProgress size={16} /> : undefined}
                >
                  Next
                </Button>
              )}
              {activeStep === 1 && (
                <Button
                  variant="contained"
                  onClick={submitConnect}
                  disabled={busy}
                  startIcon={busy ? <CircularProgress size={16} /> : undefined}
                >
                  {method === 'apiKey' ? 'Register' : 'Save token'}
                </Button>
              )}
              {activeStep === 2 && (
                <Button
                  variant="contained"
                  onClick={finish}
                  disabled={busy}
                  startIcon={busy ? <CircularProgress size={16} /> : undefined}
                >
                  Connect
                </Button>
              )}
            </Stack>
          </Box>
        </Stack>
      </CardContent>
    </Card>
  )
}
