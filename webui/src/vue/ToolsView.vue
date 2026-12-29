<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import {
  MiuixArrowPreference,
  MiuixButton,
  MiuixCard,
  MiuixIcon,
  MiuixIconButton,
  MiuixProgressIndicator,
  MiuixSmallTitle,
  MiuixSwitchPreference,
  MiuixTopAppBar,
  showSnackbar,
} from 'miuix-vue'
import { BankCards, Close, Edit, Lock, Replace, Reset, Update } from 'miuix-vue/icons'
import type { Cli, KeyboxUpdaterStatus } from '../cli'
import MiuixBottomSheet from './StableBottomSheet.vue'
import { i18n } from '../i18n'
import { isSecurityPatchDate } from '../security_patch'

export type ToolEvent =
  | 'installKeybox'
  | 'syncSecurityPatch'
  | 'restoreSecurityPatch'
  | 'customSecurityPatch'
  | 'spoofPif'
  | 'clearGmsCache'
  | 'repairRkp'
  | 'issueRkp'
  | 'openSoterLocal'

type BusyPatch = 'sync' | 'restore' | null
type SheetId = 'rkp' | 'patch' | 'updater'
type IconValue = typeof BankCards | null

interface ToolAction {
  event: ToolEvent
  icon: IconValue
  title: string
  summary: string
}

interface ToolRow {
  key: string
  icon: IconValue
  title: string
  summary: string
  event?: ToolEvent
  sheet?: SheetId
}

const props = defineProps<{
  cli: Cli
  securityPatchBusy: BusyPatch
  maintenanceBusy: 'gms' | 'rkp' | null
  rkpIssuanceBusy: boolean
  securityPatch: string | null
}>()

const emit = defineEmits<{
  installKeybox: []
  syncSecurityPatch: []
  restoreSecurityPatch: []
  applySecurityPatch: [date: string]
  spoofPif: []
  clearGmsCache: []
  repairRkp: []
  issueRkp: []
  openSoterLocal: []
  'overlay-open': []
  'overlay-close': []
}>()

function runTool(event: ToolEvent): void {
  switch (event) {
    case 'installKeybox': emit('installKeybox'); break
    case 'syncSecurityPatch': emit('syncSecurityPatch'); break
    case 'restoreSecurityPatch': emit('restoreSecurityPatch'); break
    case 'spoofPif': emit('spoofPif'); break
    case 'clearGmsCache': emit('clearGmsCache'); break
    case 'repairRkp': emit('repairRkp'); break
    case 'issueRkp': emit('issueRkp'); break
    case 'openSoterLocal': emit('openSoterLocal'); break
  }
}

function tr(key: string, fallback: string): string {
  const value = i18n.t(key)
  return value === key ? fallback : value
}

const activeSheet = ref<SheetId | null>(null)
const sheetOpen = computed({
  get: () => activeSheet.value !== null,
  set: (open: boolean) => { if (!open) activeSheet.value = null },
})
// Keep the last sheet's content while the close animation plays.
const shownSheet = ref<SheetId>('rkp')

watch(activeSheet, (sheet, previous) => {
  if (sheet !== null) shownSheet.value = sheet
  if (sheet !== null && previous === null) emit('overlay-open')
  else if (sheet === null && previous !== null) emit('overlay-close')
})

defineExpose({ dismissOverlay: () => { activeSheet.value = null } })

const updaterStatus = ref<KeyboxUpdaterStatus | null>(null)
const updaterEnabled = ref(false)
const updaterBaseUrl = ref('')
const updaterBusy = ref<'load' | 'save' | 'check' | null>(null)
const updaterError = ref('')

const updaterBaseUrlValid = computed(() => {
  const value = updaterBaseUrl.value.trim()
  if (value === '' || value.length > 2048) return false
  try {
    const uri = new URL(value)
    return uri.protocol === 'https:' && uri.search === '' && uri.hash === ''
  } catch {
    return false
  }
})

const updaterSummary = computed(() => {
  if (updaterStatus.value === null) {
    return tr('tools_keybox_update_desc', 'Download and install a Keybox from a private source.')
  }
  return updaterStatus.value.enabled
    ? tr('tools_keybox_update_on', 'Enabled')
    : tr('tools_keybox_update_off', 'Disabled')
})

function formatUnixTime(value: number | null | undefined): string {
  if (value === null || value === undefined) return '—'
  return new Date(value * 1000).toLocaleString(i18n.lang)
}

async function loadUpdaterStatus(): Promise<void> {
  updaterBusy.value = 'load'
  updaterError.value = ''
  try {
    const status = await props.cli.getKeyboxUpdaterStatus()
    updaterStatus.value = status
    updaterEnabled.value = status.enabled
    updaterBaseUrl.value = status.base_url
  } catch (error) {
    updaterError.value = error instanceof Error ? error.message : String(error)
  } finally {
    updaterBusy.value = null
  }
}

async function saveUpdater(): Promise<void> {
  if (updaterBusy.value !== null || !updaterBaseUrlValid.value) return
  updaterBusy.value = 'save'
  updaterError.value = ''
  try {
    updaterStatus.value = await props.cli.setKeyboxUpdater(
      updaterEnabled.value,
      updaterBaseUrl.value.trim(),
    )
    void showSnackbar({
      message: tr('tools_keybox_update_saved', 'Updater settings saved.'),
      duration: 'long',
    })
  } catch (error) {
    updaterError.value = error instanceof Error ? error.message : String(error)
  } finally {
    updaterBusy.value = null
  }
}

async function checkUpdaterNow(): Promise<void> {
  if (updaterBusy.value !== null) return
  updaterBusy.value = 'check'
  updaterError.value = ''
  try {
    const outcome = await props.cli.updatePrivateKeybox()
    updaterStatus.value = await props.cli.getKeyboxUpdaterStatus()
    void showSnackbar({
      message: outcome.changed
        ? tr('tools_keybox_update_installed', 'Keybox updated.')
        : tr('tools_keybox_update_current', 'Already up to date.'),
      duration: 'long',
    })
  } catch (error) {
    updaterError.value = error instanceof Error ? error.message : String(error)
  } finally {
    updaterBusy.value = null
  }
}

const updaterBrowseOpen = ref(false)
const updaterBrowseFrame = ref<HTMLIFrameElement | null>(null)
const updaterInstallBusy = ref(false)

const updaterBrowseOrigin = computed(() => {
  try {
    return new URL(updaterBaseUrl.value.trim()).origin
  } catch {
    return ''
  }
})

function onUpdaterBrowseLoad(): void {
  const frame = updaterBrowseFrame.value
  if (frame?.contentWindow && updaterBrowseOrigin.value !== '') {
    frame.contentWindow.postMessage({ type: 'handshake' }, updaterBrowseOrigin.value)
  }
}

function onUpdaterMessage(event: MessageEvent): void {
  if (updaterBrowseOrigin.value === '' || event.origin !== updaterBrowseOrigin.value) return
  const data = event.data as { type?: string, url?: unknown, error?: unknown } | null
  if (data?.type === 'download' && typeof data.url === 'string') {
    void installUpdaterUrl(data.url)
  } else if (data?.type === 'error') {
    updaterError.value = typeof data.error === 'string'
      ? data.error
      : tr('tools_keybox_update_dl_failed', 'The source page reported a download failure.')
  }
}

async function installUpdaterUrl(url: string): Promise<void> {
  if (updaterInstallBusy.value) return
  updaterInstallBusy.value = true
  updaterError.value = ''
  try {
    const result = await props.cli.installKeyboxFromUrl(url)
    updaterStatus.value = await props.cli.getKeyboxUpdaterStatus()
    updaterBrowseOpen.value = false
    void showSnackbar({
      message: result.changed
        ? tr('tools_keybox_update_installed', 'Keybox updated.')
        : tr('tools_keybox_update_current', 'Already up to date.'),
      duration: 'long',
    })
  } catch (error) {
    updaterError.value = error instanceof Error ? error.message : String(error)
  } finally {
    updaterInstallBusy.value = false
  }
}

async function openUpdaterSourceExternal(): Promise<void> {
  if (!updaterBaseUrlValid.value) return
  try {
    await props.cli.openExternalUrl(updaterBaseUrl.value.trim())
  } catch (error) {
    updaterError.value = error instanceof Error ? error.message : String(error)
  }
}

onMounted(() => window.addEventListener('message', onUpdaterMessage))
onUnmounted(() => window.removeEventListener('message', onUpdaterMessage))

watch(activeSheet, sheet => {
  if (sheet === 'updater' && updaterStatus.value === null) void loadUpdaterStatus()
})

const sheets: Record<SheetId, { title: string, actions: ToolAction[] }> = {
  rkp: {
    title: tr('tools_rkp', 'Remote key provisioning'),
    actions: [
      {
        event: 'repairRkp',
        icon: Reset,
        title: tr('tools_repair_rkp', 'Fix RKP'),
        summary: tr('tools_repair_rkp_desc', 'Run the vendor provisioning tool after confirming the persistent-write risk.'),
      },
      {
        event: 'issueRkp',
        icon: BankCards,
        title: tr('tools_issue_rkp', 'Issue local RKP Keybox'),
        summary: tr('tools_issue_rkp_desc', 'Use this device\'s RKP service to request a certificate for a locally generated key.'),
      },
    ],
  },
  patch: {
    title: tr('tools_security_patch', 'Security patch settings'),
    actions: [
      {
        event: 'syncSecurityPatch',
        icon: Update,
        title: tr('menu_sync_security_patch', 'Sync security patch'),
        summary: tr('tools_sync_patch_desc', 'Apply the latest Google security patch date. A reboot is required.'),
      },
      {
        event: 'restoreSecurityPatch',
        icon: Reset,
        title: tr('menu_restore_default_security_patch', 'Restore default security patch'),
        summary: tr('tools_restore_patch_desc', 'Restore the device default security patch date. A reboot is required.'),
      },
      {
        event: 'customSecurityPatch',
        icon: Edit,
        title: tr('tools_custom_patch', 'Custom security patch'),
        summary: tr('tools_custom_patch_desc', 'Enter a date such as 2026-05-01. A reboot is required.'),
      },
    ],
  },
  updater: {
    title: tr('tools_keybox_update', 'Online Keybox update'),
    actions: [],
  },
}

const groups = computed<{ title: string, rows: ToolRow[] }[]>(() => [
  {
    title: tr('tools_keybox_attestation', 'Keybox & attestation'),
    rows: [
      {
        key: 'keybox',
        event: 'installKeybox',
        icon: Replace,
        title: tr('menu_replace_keybox', 'Change Keybox'),
        summary: tr('tools_keybox_desc', 'Choose a Keybox.xml file and install it for CustomMyKeymint.'),
      },
      {
        key: 'keyboxUpdate',
        sheet: 'updater',
        icon: Update,
        title: tr('tools_keybox_update', 'Online Keybox update'),
        summary: updaterSummary.value,
      },
      {
        key: 'rkp',
        sheet: 'rkp',
        icon: Lock,
        title: tr('tools_rkp', 'Remote key provisioning'),
        summary: tr('tools_rkp_desc', 'Fix RKP or issue a local RKP Keybox.'),
      },
      {
        key: 'soter',
        event: 'openSoterLocal',
        icon: BankCards,
        title: tr('soter_local_title', 'Local SOTER identities'),
        summary: tr('soter_local_tool_desc', 'Create random local identities and set app CPU-ID overrides.'),
      },
    ],
  },
  {
    title: tr('tools_play_integrity', 'Play Integrity'),
    rows: [
      {
        key: 'pif',
        event: 'spoofPif',
        icon: null,
        title: tr('menu_spoof_pif_fingerprint', 'Spoof PIF fingerprint'),
        summary: tr('tools_pif_desc', 'Fetch and apply a Pixel fingerprint for Play Integrity.'),
      },
      {
        key: 'gms',
        event: 'clearGmsCache',
        icon: Reset,
        title: tr('tools_clear_gms_cache', 'Clear GMS cache'),
        summary: tr('tools_clear_gms_cache_desc', 'Clear Play services and Play Store caches, keep app data, then stop the specified processes.'),
      },
      {
        key: 'patch',
        sheet: 'patch',
        icon: Update,
        title: tr('tools_security_patch', 'Security patch settings'),
        summary: props.securityPatch
          ?? tr('tools_security_patch_desc', 'Sync or restore the reported security patch date.'),
      },
    ],
  },
])

function isBusy(event: ToolEvent): boolean {
  if (event === 'clearGmsCache' || event === 'repairRkp') return props.maintenanceBusy !== null
  if (event === 'issueRkp') return props.rkpIssuanceBusy
  if (event === 'syncSecurityPatch' || event === 'restoreSecurityPatch') {
    return props.securityPatchBusy !== null
  }
  return false
}

function isActiveBusy(event: ToolEvent): boolean {
  return (event === 'syncSecurityPatch' && props.securityPatchBusy === 'sync')
    || (event === 'restoreSecurityPatch' && props.securityPatchBusy === 'restore')
    || (event === 'clearGmsCache' && props.maintenanceBusy === 'gms')
    || (event === 'repairRkp' && props.maintenanceBusy === 'rkp')
    || (event === 'issueRkp' && props.rkpIssuanceBusy)
}

function rowActiveBusy(row: ToolRow): boolean {
  if (row.event) return isActiveBusy(row.event)
  return row.sheet ? sheets[row.sheet].actions.some(action => isActiveBusy(action.event)) : false
}

function rowDisabled(row: ToolRow): boolean {
  if (row.event) return isBusy(row.event)
  const actions = row.sheet ? sheets[row.sheet].actions : []
  return actions.length > 0 && actions.every(action => isBusy(action.event))
}

function onRow(row: ToolRow): void {
  if (row.sheet) activeSheet.value = row.sheet
  else if (row.event) runTool(row.event)
}

const customPatchOpen = ref(false)
const customPatchDate = ref('')
const customPatchValid = computed(() => isSecurityPatchDate(customPatchDate.value.trim()))
// Inline validation instead of an unreachable submit failure: the Apply button is
// disabled while the field is empty or malformed, so explain why as soon as the
// user has typed something.
const customPatchInvalid = computed(() => customPatchDate.value.trim() !== '' && !customPatchValid.value)

function applyCustomPatch(): void {
  if (!customPatchValid.value) return
  const date = customPatchDate.value.trim()
  customPatchOpen.value = false
  activeSheet.value = null
  emit('applySecurityPatch', date)
}

function onSheetAction(action: ToolAction): void {
  if (action.event === 'customSecurityPatch') {
    customPatchOpen.value = !customPatchOpen.value
    return
  }
  activeSheet.value = null
  runTool(action.event)
}
</script>

<template>
  <section class="app-page tools-page" aria-labelledby="tools-title">
    <MiuixTopAppBar :title="tr('tools_title', 'Tools')" />
    <h1 id="tools-title" class="page-large-title">{{ tr('tools_title', 'Tools') }}</h1>

    <section v-for="group in groups" :key="group.title" class="preference-section">
      <MiuixSmallTitle :text="group.title" />
      <MiuixCard class="preference-card" press-feedback="none">
        <MiuixArrowPreference
          v-for="row in group.rows"
          :key="row.key"
          :title="row.title"
          :summary="row.summary"
          :disabled="rowDisabled(row)"
          :hold-down="rowActiveBusy(row)"
          @click="onRow(row)"
        >
          <template #start>
            <span class="preference-icon">
              <MiuixProgressIndicator
                v-if="rowActiveBusy(row)"
                type="circular"
                :size="22"
                :stroke-width="2.5"
              />
              <MiuixIcon v-else-if="row.icon" :icon="row.icon" :size="23" />
              <svg v-else width="23" height="23" viewBox="0 0 24 24" fill="none"
                stroke="currentColor" stroke-width="1.8" stroke-linecap="round"
                stroke-linejoin="round" aria-hidden="true">
                <path d="M3 11.5a9 9 0 0 1 18 0v2M3 15c-.1 1.5-.4 2.8-.9 4M5.5 17c.5-1.6.5-3.3.5-5.5a6 6 0 0 1 12 0c0 3.3-.5 6-1.7 8.5M6.5 20c1.7-2.5 2.5-5.4 2.5-8.5a3 3 0 0 1 6 0c0 3.8-.7 7-2.2 10M9.7 21.5c1.5-3 2.3-6.3 2.3-10M20.5 17c-.2 1-.5 2-1 3" />
              </svg>
            </span>
          </template>
        </MiuixArrowPreference>
      </MiuixCard>
    </section>

    <MiuixBottomSheet v-model="sheetOpen" :title="sheets[shownSheet].title">
      <template #start-action>
        <MiuixIconButton
          :aria-label="tr('functional_button_cancel', 'Cancel')"
          @click="activeSheet = null"
        >
          <MiuixIcon :icon="Close" :size="22" />
        </MiuixIconButton>
      </template>
      <div class="tool-sheet">
        <MiuixCard v-if="sheets[shownSheet].actions.length > 0" class="preference-card" press-feedback="none">
          <MiuixArrowPreference
            v-for="action in sheets[shownSheet].actions"
            :key="action.event"
            :title="action.title"
            :summary="action.summary"
            :disabled="isBusy(action.event)"
            :hold-down="isActiveBusy(action.event)"
            @click="onSheetAction(action)"
          >
            <template #start>
              <span class="preference-icon">
                <MiuixProgressIndicator
                  v-if="isActiveBusy(action.event)"
                  type="circular"
                  :size="22"
                  :stroke-width="2.5"
                />
                <MiuixIcon v-else-if="action.icon" :icon="action.icon" :size="23" />
              </span>
            </template>
          </MiuixArrowPreference>
        </MiuixCard>
        <div v-if="shownSheet === 'patch' && customPatchOpen" class="custom-patch">
          <label class="custom-patch__field">
            <span>{{ tr('tools_custom_patch_label', 'Patch date') }}</span>
            <input
              v-model="customPatchDate"
              type="text"
              inputmode="numeric"
              maxlength="10"
              spellcheck="false"
              autocomplete="off"
              :placeholder="tr('tools_custom_patch_placeholder', '2026-05-01')"
            >
          </label>
          <p v-if="customPatchInvalid" class="custom-patch__error" role="alert">{{ tr('tools_custom_patch_invalid', 'Enter a valid date (YYYY-MM-DD).') }}</p>
          <MiuixButton type="primary" :disabled="!customPatchValid || securityPatchBusy !== null" @click="applyCustomPatch">
            {{ tr('tools_custom_patch_apply', 'Apply') }}
          </MiuixButton>
        </div>
        <div v-if="shownSheet === 'updater'" class="custom-patch">
          <MiuixCard class="preference-card" press-feedback="none">
            <MiuixSwitchPreference
              :model-value="updaterEnabled"
              :disabled="updaterBusy !== null"
              :title="tr('tools_keybox_update_enabled', 'Enable daily updates')"
              :summary="tr('tools_keybox_update_enabled_desc', 'Check the private source once a day and replace the Keybox when a newer valid entry is published.')"
              @update:model-value="updaterEnabled = $event"
            />
          </MiuixCard>
          <label class="custom-patch__field">
            <span>{{ tr('tools_keybox_update_url', 'Private source base URL') }}</span>
            <input
              v-model="updaterBaseUrl"
              type="url"
              spellcheck="false"
              autocomplete="off"
              :placeholder="tr('tools_keybox_update_url_ph', 'https://keybox.example.com/private')"
            >
          </label>
          <p v-if="!updaterBaseUrlValid" class="custom-patch__error" role="alert">
            {{ tr('tools_keybox_update_url_invalid', 'Enter an HTTPS URL without query or fragment.') }}
          </p>
          <MiuixButton
            type="primary"
            :disabled="updaterBusy !== null || !updaterBaseUrlValid"
            @click="saveUpdater"
          >
            {{ tr('tools_keybox_update_save', 'Save settings') }}
          </MiuixButton>
          <MiuixButton
            :disabled="updaterBusy !== null || !(updaterStatus?.enabled ?? false)"
            @click="checkUpdaterNow"
          >
            {{ tr('tools_keybox_update_check_now', 'Check now') }}
          </MiuixButton>
          <MiuixButton
            :disabled="updaterBusy !== null || updaterInstallBusy || !updaterBaseUrlValid"
            @click="updaterBrowseOpen = !updaterBrowseOpen"
          >
            {{ updaterBrowseOpen
              ? tr('tools_keybox_update_browse_close', 'Hide source page')
              : tr('tools_keybox_update_browse', 'Open source page') }}
          </MiuixButton>
          <MiuixButton
            :disabled="updaterBusy !== null || updaterInstallBusy || !updaterBaseUrlValid"
            @click="openUpdaterSourceExternal"
          >
            {{ tr('tools_keybox_update_open_external', 'Open in browser') }}
          </MiuixButton>
          <div v-if="updaterBrowseOpen && updaterBaseUrlValid" class="updater-browse">
            <p class="updater-browse__hint">
              {{ tr('tools_keybox_update_browse_hint', 'Pick an entry in the page and confirm the download; the module installs the returned link automatically.') }}
            </p>
            <iframe
              ref="updaterBrowseFrame"
              class="updater-browse__frame"
              :src="updaterBaseUrl.trim()"
              @load="onUpdaterBrowseLoad"
            />
          </div>
          <p v-if="updaterInstallBusy" class="updater-status">
            {{ tr('tools_keybox_update_installing', 'Installing the downloaded Keybox…') }}
          </p>
          <div class="updater-status">
            <p>{{ tr('tools_keybox_update_status', 'Status') }}: {{ updaterStatus === null ? '—' : updaterStatus.enabled ? tr('tools_keybox_update_on', 'Enabled') : tr('tools_keybox_update_off', 'Disabled') }}</p>
            <p>{{ tr('tools_keybox_update_installed_id', 'Installed ID') }}: {{ updaterStatus?.installed_id ?? '—' }}</p>
            <p>{{ tr('tools_keybox_update_last_check', 'Last check') }}: {{ formatUnixTime(updaterStatus?.last_check_unix) }}</p>
            <p>{{ tr('tools_keybox_update_next_check', 'Next check') }}: {{ formatUnixTime(updaterStatus?.next_check_unix) }}</p>
            <p v-if="updaterStatus?.last_result">{{ tr('tools_keybox_update_last_result', 'Last result') }}: {{ updaterStatus.last_result }}</p>
            <p v-if="updaterStatus?.last_error" class="custom-patch__error">{{ updaterStatus.last_error }}</p>
            <p v-if="updaterError" class="custom-patch__error">{{ updaterError }}</p>
            <p v-if="updaterStatus === null && updaterError === ''">{{ tr('tools_keybox_update_loading', 'Loading…') }}</p>
          </div>
        </div>
      </div>
    </MiuixBottomSheet>
  </section>
</template>
<style scoped>
.custom-patch { display: grid; gap: 10px; padding: 12px 16px 4px; }
.custom-patch__field { display: grid; gap: 6px; color: var(--m-color-on-surface-variant-summary); font-size: 13px; }
.custom-patch__field input {
  box-sizing: border-box;
  width: 100%;
  min-height: 48px;
  padding: 12px 14px;
  border: 1px solid var(--m-color-outline);
  border-radius: 14px;
  background: var(--m-color-surface-container);
  color: var(--m-color-on-surface);
  font: inherit;
  font-size: 16px;
  font-variant-numeric: tabular-nums;
  letter-spacing: .02em;
}
.custom-patch__field input:focus-visible { outline: 2px solid var(--m-color-primary); outline-offset: -2px; }
.custom-patch__error { margin: 0; color: var(--m-color-error); font-size: 13px; }
.updater-status { display: grid; gap: 4px; font-size: 13px; color: var(--m-color-on-surface-variant-summary); }
.updater-status p { margin: 0; word-break: break-all; }
.updater-browse { display: grid; gap: 8px; }
.updater-browse__hint { margin: 0; font-size: 13px; color: var(--m-color-on-surface-variant-summary); }
.updater-browse__frame {
  box-sizing: border-box;
  width: 100%;
  height: 60vh;
  border: 1px solid var(--m-color-outline);
  border-radius: 14px;
  background: #fff;
}
</style>
