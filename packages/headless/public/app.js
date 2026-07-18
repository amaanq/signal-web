// Copyright 2026 Signal Web contributors
// SPDX-License-Identifier: AGPL-3.0-only

export {};

const elements = Object.fromEntries(
  [
    'app-version',
    'attachment-button',
    'accept-message-request',
    'attachment-input',
    'attachment-name',
    'attachment-remove',
    'attachment-selection',
    'attachment-size',
    'back-button',
    'composer',
    'composer-status',
    'connection-label',
    'conversation-count',
    'conversation-list',
    'core-stats',
    'device-name',
    'edit-message-cancel',
    'edit-message-dialog',
    'edit-message-error',
    'edit-message-form',
    'edit-message-input',
    'failed-outbox-count',
    'failed-outbox-notice',
    'install-button',
    'login-error',
    'login-form',
    'login-view',
    'logout-button',
    'message-count',
    'message-input',
    'message-list',
    'new-chat-button',
    'new-chat-cancel',
    'new-chat-dialog',
    'new-chat-error',
    'new-chat-form',
    'new-chat-phone',
    'new-chat-username',
    'notification-button',
    'notification-status',
    'provisioning-activity',
    'provisioning-cancel',
    'provisioning-copy',
    'provisioning-finish',
    'provisioning-form',
    'provisioning-panel',
    'provisioning-qr',
    'provisioning-qr-frame',
    'provisioning-recovery',
    'provisioning-recovery-confirm',
    'provisioning-recovery-status',
    'provisioning-spinner',
    'provisioning-start',
    'provisioning-status',
    'provisioning-title',
    'reply-author',
    'reply-cancel',
    'reply-preview',
    'reply-text',
    'send-button',
    'safety-number-button',
    'safety-number-close',
    'safety-number-dialog',
    'safety-number-digits',
    'safety-number-error',
    'safety-number-identities',
    'safety-number-local-aci',
    'safety-number-qr',
    'safety-number-remote-aci',
    'safety-number-status',
    'safety-number-sync-failure',
    'safety-number-sync-failure-status',
    'safety-number-sync-failure-title',
    'safety-number-sync-retry',
    'safety-number-verify',
    'thread-panel',
    'thread-subtitle',
    'thread-title',
    'unread-total',
    'welcome-copy',
    'welcome-panel',
    'welcome-title',
    'workspace-view',
  ].map(id => [id, document.getElementById(id)])
);

let installPrompt;
let activeConversation;
let activeReadWatermark = 0;
let composerBusy = false;
let conversations = [];
let editingMessage;
let failedOutgoing = [];
let failedOutgoingActions = [];
let failedVerificationSyncs = [];
let localTypingConversationId;
let localTypingLastSentAt = 0;
let localTypingStarted = false;
let localTypingStopTimer;
let liveEventSource;
let notificationBusy = false;
let notificationError = '';
let provisioningPollTimer;
let provisioningRevision = 0;
let registrationRecoveryRequired = false;
let replyingTo;
let remoteTyping;
let remoteTypingTimer;
let safetyNumber;
let safetyNumberBusy = false;
let safetyNumberRevision = 0;
let safetyNumberSyncRetryBusy = false;
let selectedAttachment;

const NOTIFICATIONS_ENABLED_KEY = 'relay-notifications-enabled';
const PUSH_SUBSCRIPTION_CHANGED = 'relay-push-subscription-changed';

const POLLABLE_PROVISIONING_PHASES = new Set([
  'connecting',
  'waiting-for-scan',
  'linking',
]);

async function api(path, options = {}) {
  const response = await fetch(path, {
    credentials: 'same-origin',
    ...options,
    headers: {
      ...(options.body ? { 'Content-Type': 'application/json' } : {}),
      ...options.headers,
    },
  });
  let body;
  try {
    body = await response.json();
  } catch {
    body = {};
  }
  if (response.status === 401 && path !== '/api/session') {
    lockBrowser();
  }
  if (!response.ok) {
    throw new Error(
      body.error?.message || `Request failed (${response.status})`
    );
  }
  return body;
}

function showLogin() {
  clearSensitiveClientState();
  elements['workspace-view'].hidden = true;
  elements['login-view'].hidden = false;
  document.getElementById('password').focus();
}

function clearSensitiveClientState() {
  provisioningRevision += 1;
  stopProvisioningPolling();
  stopLiveEvents();
  stopLocalTyping({ notify: false });
  clearRemoteTyping();
  activeConversation = undefined;
  activeReadWatermark = 0;
  conversations = [];
  failedOutgoing = [];
  failedOutgoingActions = [];
  failedVerificationSyncs = [];
  registrationRecoveryRequired = false;
  setProvisioningQrVisible(false);
  elements['conversation-list'].replaceChildren();
  elements['failed-outbox-count'].textContent = '';
  elements['failed-outbox-notice'].hidden = true;
  elements['message-list'].replaceChildren();
  elements['thread-title'].textContent = '';
  elements['thread-subtitle'].textContent = '';
  elements['safety-number-button'].hidden = true;
  elements['composer-status'].textContent = '';
  elements['connection-label'].textContent = '';
  elements['notification-status'].textContent = '';
  elements['conversation-count'].textContent = '0';
  elements['message-count'].textContent = '0';
  elements['unread-total'].textContent = '0';
  elements['unread-total'].hidden = true;
  elements['provisioning-copy'].textContent = '';
  elements['provisioning-status'].textContent = '';
  elements['provisioning-recovery-status'].textContent = '';
  elements['message-input'].value = '';
  clearSafetyNumber();
  editingMessage = undefined;
  if (elements['edit-message-dialog'].open) {
    elements['edit-message-dialog'].close();
  }
  elements['edit-message-form'].reset();
  elements['edit-message-error'].textContent = '';
  elements['edit-message-error'].hidden = true;
  if (elements['new-chat-dialog'].open) {
    elements['new-chat-dialog'].close();
  }
  composerBusy = false;
  notificationBusy = false;
  notificationError = '';
  clearReplyTarget();
  clearSelectedAttachment();
  updateComposerControls();
  elements['login-form'].reset();
  elements['provisioning-form'].reset();
  elements['new-chat-form'].reset();
  updateNotificationButton();
}

function lockBrowser() {
  clearSensitiveClientState();
  window.location.replace('/');
}

function stopLiveEvents() {
  liveEventSource?.close();
  liveEventSource = undefined;
}

function showWorkspace() {
  elements['login-view'].hidden = true;
  elements['workspace-view'].hidden = false;
}

function stopProvisioningPolling() {
  if (provisioningPollTimer) {
    clearTimeout(provisioningPollTimer);
    provisioningPollTimer = undefined;
  }
}

function scheduleProvisioningPoll(revision) {
  stopProvisioningPolling();
  provisioningPollTimer = setTimeout(() => {
    void refreshProvisioningStatus(revision);
  }, 1_000);
}

function setProvisioningQrVisible(visible) {
  const frame = elements['provisioning-qr-frame'];
  const image = elements['provisioning-qr'];
  if (visible && frame.hidden) {
    image.src = `/api/provisioning/qr?request=${Date.now()}`;
    frame.hidden = false;
  } else if (!visible && !frame.hidden) {
    frame.hidden = true;
    image.removeAttribute('src');
  }
}

function renderRegistrationRecovery({ busy = false, error = null } = {}) {
  stopProvisioningPolling();
  setProvisioningQrVisible(false);
  elements['provisioning-panel'].hidden = false;
  elements['provisioning-panel'].setAttribute('aria-busy', String(busy));
  elements['provisioning-title'].textContent = 'Resolve interrupted link';
  elements['provisioning-copy'].textContent =
    'Clear the interrupted registration only after removing its device from your phone.';
  elements['provisioning-recovery'].hidden = false;
  elements['provisioning-form'].hidden = true;
  elements['provisioning-activity'].hidden = true;
  elements['provisioning-cancel'].hidden = true;
  elements['provisioning-finish'].hidden = true;
  elements['provisioning-status'].hidden = true;
  elements['provisioning-recovery-confirm'].disabled = busy;
  elements['provisioning-recovery-status'].setAttribute(
    'role',
    error ? 'alert' : 'status'
  );
  elements['provisioning-recovery-status'].classList.toggle(
    'provisioning-recovery-status--error',
    Boolean(error)
  );
  elements['provisioning-recovery-status'].textContent = busy
    ? 'Clearing the interrupted registration…'
    : error || '';
}

function renderProvisioning(status, { cancelled = false } = {}) {
  if (registrationRecoveryRequired) {
    renderRegistrationRecovery();
    return;
  }

  const { error, phase } = status;
  const isIdle = phase === 'idle';
  const isFailed = phase === 'failed';
  const isWaiting = phase === 'waiting-for-scan';
  const isSpinning =
    phase === 'connecting' || phase === 'linking' || phase === 'cancelling';
  const showForm = isIdle || isFailed;

  elements['provisioning-panel'].hidden = false;
  elements['provisioning-title'].textContent = 'Connect Relay to Signal';
  elements['provisioning-recovery'].hidden = true;
  elements['provisioning-form'].hidden = !showForm;
  elements['provisioning-start'].textContent = isFailed
    ? 'Try again'
    : 'Start linking';
  elements['provisioning-cancel'].hidden = !(
    phase === 'connecting' || isWaiting
  );
  elements['provisioning-finish'].hidden = phase !== 'linked';
  elements['provisioning-spinner'].hidden = !isSpinning;
  elements['provisioning-activity'].hidden = !(isSpinning || isWaiting);
  elements['provisioning-panel'].setAttribute('aria-busy', String(isSpinning));
  elements['provisioning-status'].hidden = false;
  setProvisioningQrVisible(isWaiting);

  let message = '';
  if (phase === 'connecting') {
    elements['provisioning-copy'].textContent =
      'Keep this page open while Relay creates a private linking session.';
    message = 'Opening a private link with the Signal service…';
  } else if (isWaiting) {
    elements['provisioning-copy'].textContent =
      'This QR code belongs only to the current linking session.';
    message = 'Scan the QR code with Signal on your phone.';
  } else if (phase === 'linking') {
    elements['provisioning-copy'].textContent =
      'Your phone approved the link. Relay is saving the new device keys.';
    message = 'Phone approved. Registering this Relay device…';
  } else if (phase === 'linked') {
    elements['provisioning-copy'].textContent =
      'The new device credentials are stored in the encrypted headless core.';
    message = 'Relay is linked. Your conversations will appear as they sync.';
  } else if (isFailed) {
    elements['provisioning-copy'].textContent =
      'Review the error, then start a new private linking session.';
    message = error || 'Linking failed. Check the phone and try again.';
  } else if (phase === 'cancelling') {
    elements['provisioning-copy'].textContent =
      'Relay is closing the current private linking session.';
    message = 'Cancelling the link request…';
  } else if (cancelled) {
    elements['provisioning-copy'].textContent =
      'The linking session is closed. Start again whenever you are ready.';
    message = 'Linking cancelled. You can start again when ready.';
  } else {
    elements['provisioning-copy'].textContent =
      'Give this browser a name, then scan the private QR code from Signal on your phone.';
  }

  elements['provisioning-status'].classList.toggle(
    'provisioning-status--error',
    isFailed
  );
  elements['provisioning-status'].setAttribute(
    'role',
    isFailed ? 'alert' : 'status'
  );
  elements['provisioning-status'].textContent = message;

  if (POLLABLE_PROVISIONING_PHASES.has(phase)) {
    scheduleProvisioningPoll(provisioningRevision);
  } else {
    stopProvisioningPolling();
  }
}

function formatTime(timestamp) {
  return new Intl.DateTimeFormat(undefined, {
    hour: 'numeric',
    minute: '2-digit',
  }).format(new Date(timestamp));
}

function formatFileSize(size) {
  if (size < 1024) {
    return `${size} B`;
  }
  if (size < 1024 * 1024) {
    return `${(size / 1024).toFixed(size < 10 * 1024 ? 1 : 0)} KiB`;
  }
  return `${(size / (1024 * 1024)).toFixed(size < 10 * 1024 * 1024 ? 1 : 0)} MiB`;
}

function renderThreadSubtitle() {
  if (!activeConversation) {
    elements['thread-subtitle'].textContent = '';
    return;
  }
  if (
    remoteTyping?.conversationId === activeConversation.id &&
    remoteTyping.expiresAt > Date.now()
  ) {
    elements['thread-subtitle'].textContent =
      activeConversation.type === 'group' && remoteTyping.senderAci
        ? 'Someone is typing…'
        : 'Typing…';
    return;
  }
  elements['thread-subtitle'].textContent =
    activeConversation.type === 'group'
      ? 'Group conversation'
      : 'Direct conversation';
}

function clearRemoteTyping() {
  if (remoteTypingTimer) {
    clearTimeout(remoteTypingTimer);
    remoteTypingTimer = undefined;
  }
  remoteTyping = undefined;
  renderThreadSubtitle();
}

function handleRemoteTyping(event) {
  const now = Date.now();
  if (
    typeof event !== 'object' ||
    event == null ||
    typeof event.conversationId !== 'string' ||
    typeof event.started !== 'boolean' ||
    !Number.isSafeInteger(event.expiresAt) ||
    event.expiresAt <= now ||
    event.expiresAt > now + 60_000 ||
    activeConversation.id !== event.conversationId
  ) {
    return;
  }
  if (!event.started) {
    clearRemoteTyping();
    return;
  }
  if (remoteTypingTimer) {
    clearTimeout(remoteTypingTimer);
  }
  remoteTyping = event;
  renderThreadSubtitle();
  remoteTypingTimer = setTimeout(() => {
    remoteTypingTimer = undefined;
    remoteTyping = undefined;
    renderThreadSubtitle();
  }, event.expiresAt - now);
}

async function postLocalTyping(conversationId, started) {
  try {
    await api(
      `/api/conversations/${encodeURIComponent(conversationId)}/typing`,
      {
        body: JSON.stringify({ started }),
        method: 'POST',
      }
    );
  } catch {
    // Typing indicators are best-effort and never block message sending.
  }
}

function stopLocalTyping({ notify = true } = {}) {
  if (localTypingStopTimer) {
    clearTimeout(localTypingStopTimer);
    localTypingStopTimer = undefined;
  }
  const conversationId = localTypingConversationId;
  const wasStarted = localTypingStarted;
  localTypingConversationId = undefined;
  localTypingLastSentAt = 0;
  localTypingStarted = false;
  if (notify && wasStarted && conversationId) {
    void postLocalTyping(conversationId, false);
  }
}

function updateLocalTyping() {
  const conversation = activeConversation;
  if (
    !conversation ||
    conversation.messageRequest ||
    (conversation.type !== 'direct' && conversation.type !== 'group') ||
    elements['message-input'].value.length === 0
  ) {
    stopLocalTyping();
    return;
  }
  const now = Date.now();
  if (
    localTypingStarted &&
    localTypingConversationId === conversation.id &&
    now - localTypingLastSentAt < 3_000
  ) {
    if (localTypingStopTimer) {
      clearTimeout(localTypingStopTimer);
    }
  } else {
    if (
      localTypingStarted &&
      localTypingConversationId &&
      localTypingConversationId !== conversation.id
    ) {
      void postLocalTyping(localTypingConversationId, false);
    }
    localTypingConversationId = conversation.id;
    localTypingLastSentAt = now;
    localTypingStarted = true;
    void postLocalTyping(conversation.id, true);
  }
  localTypingStopTimer = setTimeout(() => {
    stopLocalTyping();
  }, 10_000);
}

function clearSelectedAttachment() {
  selectedAttachment = undefined;
  elements['attachment-input'].value = '';
  elements['attachment-name'].textContent = '';
  elements['attachment-size'].textContent = '';
  elements['attachment-selection'].hidden = true;
}

function clearReplyTarget({ focus = false } = {}) {
  replyingTo = undefined;
  elements['reply-author'].textContent = 'Replying to message';
  elements['reply-text'].textContent = '';
  elements['reply-preview'].hidden = true;
  if (focus && activeConversation) {
    elements['message-input'].focus();
  }
}

function selectReplyTarget(message) {
  if (
    composerBusy ||
    (activeConversation?.type !== 'direct' &&
      activeConversation?.type !== 'group') ||
    message.conversationId !== activeConversation.id ||
    message.direction === 'system' ||
    message.deletedForEveryone ||
    !message.body
  ) {
    return;
  }
  clearSelectedAttachment();
  replyingTo = message;
  elements['reply-author'].textContent =
    message.direction === 'outgoing'
      ? 'Replying to your message'
      : 'Replying to message';
  elements['reply-text'].textContent = message.body;
  elements['reply-preview'].hidden = false;
  elements['message-input'].focus();
}

function openMessageEditor(message) {
  if (
    activeConversation?.type !== 'direct' ||
    message.conversationId !== activeConversation.id ||
    message.direction !== 'outgoing' ||
    message.deletedForEveryone ||
    !message.body ||
    message.attachments.length > 0
  ) {
    return;
  }
  editingMessage = message;
  elements['edit-message-error'].textContent = '';
  elements['edit-message-error'].hidden = true;
  elements['edit-message-input'].value = message.body;
  elements['edit-message-dialog'].showModal();
  elements['edit-message-input'].focus();
  elements['edit-message-input'].setSelectionRange(
    message.body.length,
    message.body.length
  );
}

function closeMessageEditor() {
  editingMessage = undefined;
  elements['edit-message-form'].reset();
  elements['edit-message-error'].textContent = '';
  elements['edit-message-error'].hidden = true;
  if (elements['edit-message-dialog'].open) {
    elements['edit-message-dialog'].close();
  }
}

function clearSafetyNumber({ close = true } = {}) {
  safetyNumberRevision += 1;
  safetyNumber = undefined;
  safetyNumberBusy = false;
  safetyNumberSyncRetryBusy = false;
  elements['safety-number-dialog'].removeAttribute('aria-busy');
  elements['safety-number-status'].textContent = '';
  elements['safety-number-sync-failure'].hidden = true;
  elements['safety-number-sync-failure'].removeAttribute('aria-busy');
  elements['safety-number-sync-failure-title'].textContent = '';
  elements['safety-number-sync-failure-status'].textContent = '';
  elements['safety-number-sync-retry'].disabled = false;
  elements['safety-number-digits'].textContent = '';
  elements['safety-number-error'].textContent = '';
  elements['safety-number-error'].hidden = true;
  elements['safety-number-identities'].hidden = true;
  elements['safety-number-local-aci'].textContent = '';
  elements['safety-number-remote-aci'].textContent = '';
  elements['safety-number-qr'].hidden = true;
  elements['safety-number-qr'].removeAttribute('src');
  elements['safety-number-verify'].hidden = true;
  elements['safety-number-verify'].disabled = false;
  elements['safety-number-close'].disabled = false;
  if (close && elements['safety-number-dialog'].open) {
    elements['safety-number-dialog'].close();
  }
}

function getFailedVerificationSyncForConversation(conversationId) {
  return failedVerificationSyncs
    .filter(failure => failure.conversationId === conversationId)
    .reduce(
      (newest, failure) =>
        !newest || failure.sentAt > newest.sentAt ? failure : newest,
      undefined
    );
}

function renderSafetyNumberSyncFailure() {
  const conversation = activeConversation;
  const failure =
    conversation?.type === 'direct'
      ? getFailedVerificationSyncForConversation(conversation.id)
      : undefined;
  const panel = elements['safety-number-sync-failure'];
  panel.hidden = !failure;
  if (!failure) {
    panel.removeAttribute('aria-busy');
    elements['safety-number-sync-failure-title'].textContent = '';
    elements['safety-number-sync-failure-status'].textContent = '';
    elements['safety-number-sync-retry'].disabled = false;
    return;
  }
  elements['safety-number-sync-failure-title'].textContent = failure.verified
    ? 'Verification did not sync to linked devices'
    : 'Verification removal did not sync to linked devices';
  if (!safetyNumberSyncRetryBusy) {
    elements['safety-number-sync-failure-status'].textContent = '';
  }
  elements['safety-number-sync-retry'].disabled = safetyNumberSyncRetryBusy;
}

function renderSafetyNumber(value) {
  safetyNumber = value;
  const verified = value.verificationStatus === 'verified';
  const identityChanged =
    value.identityChanged || value.verificationStatus === 'unverified';
  elements['safety-number-status'].classList.toggle(
    'safety-number-status--warning',
    identityChanged
  );
  elements['safety-number-status'].classList.toggle(
    'safety-number-status--verified',
    verified
  );
  if (verified) {
    elements['safety-number-status'].textContent =
      'Verified on this Relay device';
  } else if (identityChanged) {
    elements['safety-number-status'].textContent =
      'The contact identity changed. Compare this new safety number.';
  } else {
    elements['safety-number-status'].textContent = 'Not yet marked as verified';
  }
  elements['safety-number-digits'].textContent = value.number;
  elements['safety-number-local-aci'].textContent = value.localAci;
  elements['safety-number-remote-aci'].textContent = value.remoteAci;
  elements['safety-number-identities'].hidden = false;
  elements['safety-number-qr'].src = `${value.qrUrl}?request=${Date.now()}`;
  elements['safety-number-qr'].hidden = false;
  elements['safety-number-verify'].textContent = verified
    ? 'Clear verified status'
    : 'Mark as verified';
  elements['safety-number-verify'].hidden = false;
  renderSafetyNumberSyncFailure();
}

async function openSafetyNumber() {
  const conversation = activeConversation;
  if (!conversation || conversation.type !== 'direct') {
    return;
  }
  clearSafetyNumber({ close: false });
  const revision = safetyNumberRevision;
  elements['safety-number-dialog'].showModal();
  renderSafetyNumberSyncFailure();
  elements['safety-number-dialog'].setAttribute('aria-busy', 'true');
  elements['safety-number-status'].textContent =
    'Deriving the canonical safety number with libsignal…';
  try {
    const result = await api(
      `/api/conversations/${encodeURIComponent(conversation.id)}/safety-number`
    );
    if (
      revision !== safetyNumberRevision ||
      activeConversation?.id !== conversation.id
    ) {
      return;
    }
    renderSafetyNumber(result.safetyNumber);
  } catch (error) {
    if (revision !== safetyNumberRevision) {
      return;
    }
    elements['safety-number-status'].textContent = '';
    elements['safety-number-error'].textContent = error.message;
    elements['safety-number-error'].hidden = false;
  } finally {
    if (revision === safetyNumberRevision) {
      elements['safety-number-dialog'].removeAttribute('aria-busy');
    }
  }
}

async function toggleSafetyNumberVerification() {
  const conversation = activeConversation;
  const current = safetyNumber;
  if (
    safetyNumberBusy ||
    safetyNumberSyncRetryBusy ||
    !conversation ||
    conversation.type !== 'direct' ||
    !current
  ) {
    return;
  }
  const revision = safetyNumberRevision;
  safetyNumberBusy = true;
  elements['safety-number-dialog'].setAttribute('aria-busy', 'true');
  elements['safety-number-verify'].disabled = true;
  elements['safety-number-sync-retry'].disabled = true;
  elements['safety-number-close'].disabled = true;
  elements['safety-number-error'].hidden = true;
  try {
    const result = await api(
      `/api/conversations/${encodeURIComponent(conversation.id)}/safety-number/verification`,
      {
        body: JSON.stringify({
          expectedSafetyNumber: current.number,
          verified: current.verificationStatus !== 'verified',
        }),
        method: 'POST',
      }
    );
    if (
      revision === safetyNumberRevision &&
      activeConversation?.id === conversation.id
    ) {
      renderSafetyNumber(result.safetyNumber);
    }
  } catch (error) {
    if (revision !== safetyNumberRevision) {
      return;
    }
    elements['safety-number-error'].textContent = error.message;
    elements['safety-number-error'].hidden = false;
  } finally {
    if (revision === safetyNumberRevision) {
      safetyNumberBusy = false;
      elements['safety-number-dialog'].removeAttribute('aria-busy');
      elements['safety-number-verify'].disabled = false;
      elements['safety-number-sync-retry'].disabled = false;
      elements['safety-number-close'].disabled = false;
    }
  }
}

async function retryFailedVerificationSync() {
  const conversation = activeConversation;
  const failure =
    conversation?.type === 'direct'
      ? getFailedVerificationSyncForConversation(conversation.id)
      : undefined;
  if (
    safetyNumberBusy ||
    safetyNumberSyncRetryBusy ||
    !conversation ||
    !failure
  ) {
    return;
  }
  const revision = safetyNumberRevision;
  let refreshed = false;
  safetyNumberSyncRetryBusy = true;
  elements['safety-number-sync-failure'].setAttribute('aria-busy', 'true');
  elements['safety-number-sync-failure-status'].textContent =
    'Retrying verification sync…';
  elements['safety-number-sync-retry'].disabled = true;
  elements['safety-number-verify'].disabled = true;
  elements['safety-number-close'].disabled = true;
  try {
    await api(`/api/outbox/${encodeURIComponent(failure.id)}/retry`, {
      method: 'POST',
    });
    await refreshFailedOutgoing();
    refreshed = true;
  } catch (error) {
    if (revision !== safetyNumberRevision) {
      return;
    }
    elements['safety-number-sync-failure-status'].textContent = error.message;
  } finally {
    if (revision === safetyNumberRevision) {
      safetyNumberSyncRetryBusy = false;
      elements['safety-number-sync-failure'].removeAttribute('aria-busy');
      elements['safety-number-sync-retry'].disabled = false;
      elements['safety-number-verify'].disabled = false;
      elements['safety-number-close'].disabled = false;
      if (refreshed && activeConversation?.id === conversation.id) {
        renderSafetyNumberSyncFailure();
      }
    }
  }
}

function updateComposerControls() {
  const canSendText = Boolean(activeConversation && !activeConversation.messageRequest);
  const canAttach =
    !activeConversation?.messageRequest &&
    (activeConversation?.type === 'direct' ||
      activeConversation?.type === 'group');
  const disabled = !canSendText || composerBusy;
  elements.composer.setAttribute('aria-busy', String(composerBusy));
  elements['message-input'].disabled = disabled;
  elements['attachment-input'].disabled = !canAttach || composerBusy;
  elements['attachment-button'].disabled = !canAttach || composerBusy;
  elements['attachment-remove'].disabled = composerBusy;
  elements['reply-cancel'].disabled = composerBusy;
  elements['send-button'].disabled = disabled;
  elements['accept-message-request'].hidden = !activeConversation?.messageRequest;
  elements['accept-message-request'].disabled =
    !activeConversation?.messageRequest || composerBusy;
}

function selectAttachment(file) {
  clearReplyTarget();
  selectedAttachment = file;
  elements['attachment-name'].textContent = file.name || 'Unnamed attachment';
  elements['attachment-size'].textContent = `${formatFileSize(file.size)} · ${
    file.type || 'application/octet-stream'
  }`;
  elements['attachment-selection'].hidden = false;
  elements['composer-status'].classList.remove('composer-status--error');
  elements['composer-status'].textContent = 'Attachment ready to send.';
}

function getFailedMessagesForConversation(conversationId) {
  return failedOutgoing.filter(item => item.conversationId === conversationId);
}

function getFailedActionsForConversation(conversationId) {
  return failedOutgoingActions.filter(
    item => item.conversationId === conversationId
  );
}

function getFailedVerificationSyncsForConversation(conversationId) {
  return failedVerificationSyncs.filter(
    item => item.conversationId === conversationId
  );
}

function getFailedActionsForMessage(message) {
  return getFailedActionsForConversation(message.conversationId).filter(
    action => action.targetMessageId === message.id
  );
}

function hasFailedAction(message, kind) {
  return getFailedActionsForMessage(message).some(
    action => action.kind === kind
  );
}

function getAllFailedOutgoing() {
  return [
    ...failedOutgoing,
    ...failedOutgoingActions,
    ...failedVerificationSyncs,
  ].sort(
    (left, right) =>
      right.sentAt - left.sentAt || right.id.localeCompare(left.id)
  );
}

function renderFailedOutboxNotice() {
  const count =
    failedOutgoing.length +
    failedOutgoingActions.length +
    failedVerificationSyncs.length;
  elements['failed-outbox-notice'].hidden = count === 0;
  elements['failed-outbox-count'].textContent = `${count} failed send${
    count === 1 ? '' : 's'
  } need attention`;
}

function createConversationButton(conversation) {
  const button = document.createElement('button');
  button.className = 'conversation-row';
  button.type = 'button';
  button.addEventListener('click', () => {
    void openConversation(conversation);
  });

  const avatar = document.createElement('span');
  avatar.className = `avatar avatar--${conversation.type}`;
  avatar.textContent = conversation.title.slice(0, 1).toLocaleUpperCase();

  const copy = document.createElement('span');
  copy.className = 'conversation-copy';
  const title = document.createElement('strong');
  title.textContent = conversation.title;
  const preview = document.createElement('span');
  preview.textContent = conversation.lastMessage || 'No messages yet';
  copy.append(title, preview);

  const meta = document.createElement('span');
  meta.className = 'conversation-meta';
  if (conversation.activeAt) {
    const time = document.createElement('time');
    time.dateTime = new Date(conversation.activeAt).toISOString();
    time.textContent = formatTime(conversation.activeAt);
    meta.append(time);
  }
  if (conversation.unreadCount > 0) {
    const unread = document.createElement('span');
    unread.className = 'unread-badge';
    unread.textContent = String(conversation.unreadCount);
    meta.append(unread);
  }
  const failedCount =
    getFailedMessagesForConversation(conversation.id).length +
    getFailedActionsForConversation(conversation.id).length +
    getFailedVerificationSyncsForConversation(conversation.id).length;
  if (failedCount > 0) {
    const failed = document.createElement('span');
    failed.className = 'failed-badge';
    failed.textContent = '!';
    failed.title = `${failedCount} failed send${failedCount === 1 ? '' : 's'}`;
    failed.setAttribute('aria-label', failed.title);
    meta.append(failed);
  }

  button.append(avatar, copy, meta);
  return button;
}

function renderConversations() {
  elements['conversation-list'].replaceChildren(
    ...conversations.map(createConversationButton)
  );
  const unread = conversations.reduce(
    (total, item) => total + item.unreadCount,
    0
  );
  elements['unread-total'].hidden = unread === 0;
  elements['unread-total'].textContent = String(unread);
  renderFailedOutboxNotice();
}

function createAttachmentPreview(attachment) {
  if (!attachment.previewKind || !attachment.previewUrl) {
    return undefined;
  }
  let preview;
  if (attachment.previewKind === 'image') {
    preview = document.createElement('img');
    preview.alt = attachment.fileName || 'Image attachment';
    preview.decoding = 'async';
    preview.loading = 'lazy';
  } else if (
    attachment.previewKind === 'audio' ||
    attachment.previewKind === 'video'
  ) {
    preview = document.createElement(attachment.previewKind);
    preview.controls = true;
    preview.preload = 'none';
  } else {
    return undefined;
  }
  preview.className = `attachment-preview attachment-preview--${attachment.previewKind}`;
  preview.src = attachment.previewUrl;
  preview.addEventListener('error', () => preview.remove(), { once: true });
  return preview;
}

function describeFailedAction(action) {
  const state =
    action.failedFromPhase === 'recipient' ? 'not delivered' : 'sync failed';
  if (action.kind === 'reaction') {
    return action.remove
      ? `Reaction ${action.emoji} removal ${state}`
      : `Reaction ${action.emoji} ${state}`;
  }
  if (action.kind === 'edit') {
    return `Edit ${state}`;
  }
  return `Delete ${state}`;
}

function createFailedAction(action) {
  const item = document.createElement('li');
  item.className = `message-failed-action message-failed-action--${action.kind}`;

  const copy = document.createElement('div');
  copy.className = 'message-failed-action-copy';
  const label = document.createElement('strong');
  label.textContent = describeFailedAction(action);
  copy.append(label);
  if (action.kind === 'edit') {
    const preview = document.createElement('span');
    preview.className = 'message-failed-action-preview';
    preview.textContent = action.body;
    copy.append(preview);
  }

  const controls = document.createElement('div');
  controls.className = 'message-failed-action-controls';
  const status = document.createElement('span');
  status.className = 'message-failed-action-status';
  status.setAttribute('role', 'status');
  status.setAttribute('aria-live', 'polite');
  const retry = document.createElement('button');
  retry.className = 'message-retry-button';
  retry.type = 'button';
  retry.textContent = 'Retry';
  retry.setAttribute('aria-label', `Retry failed ${action.kind}`);
  retry.addEventListener('click', () => {
    void retryFailedOutgoing(action, retry, status);
  });
  controls.append(status, retry);
  item.append(copy, controls);
  return item;
}

function createMessage(message) {
  const article = document.createElement('article');
  article.className = `message message--${message.direction}`;
  article.dataset.messageId = message.id;
  const failure = failedOutgoing.find(item => item.id === message.id);
  const failedActions = getFailedActionsForMessage(message);
  const failedActionKinds = new Set(failedActions.map(action => action.kind));
  if (failure) {
    article.classList.add('message--failed');
  }

  if (message.quote && !message.deletedForEveryone) {
    const quote = document.createElement('blockquote');
    quote.className = 'message-quote';
    const author = document.createElement('strong');
    author.textContent = 'Quoted message';
    const text = document.createElement('span');
    text.textContent = message.quote.text || 'Message';
    quote.append(author, text);
    if (message.quote.targetMessageId) {
      quote.tabIndex = 0;
      quote.title = 'Jump to quoted message';
      quote.addEventListener('click', () => {
        const target = Array.from(
          elements['message-list'].querySelectorAll('[data-message-id]')
        ).find(
          item => item.dataset.messageId === message.quote.targetMessageId
        );
        if (target) {
          target.tabIndex = -1;
        }
        target?.scrollIntoView({ behavior: 'smooth', block: 'center' });
        target?.focus({ preventScroll: true });
      });
    }
    article.append(quote);
  }

  if (message.deletedForEveryone) {
    const tombstone = document.createElement('p');
    tombstone.className = 'message-tombstone';
    tombstone.textContent = 'Message deleted';
    article.append(tombstone);
  } else if (message.body) {
    const body = document.createElement('p');
    body.textContent = message.body;
    article.append(body);
  }

  for (const attachment of message.deletedForEveryone
    ? []
    : message.attachments) {
    const card = document.createElement('div');
    card.className = 'attachment-card';
    const preview = createAttachmentPreview(attachment);
    const name = document.createElement('strong');
    name.textContent = attachment.fileName || attachment.contentType;
    const action = document.createElement(
      attachment.downloadUrl ? 'a' : 'span'
    );
    if (attachment.downloadUrl) {
      action.href = attachment.downloadUrl;
      action.setAttribute('download', '');
      action.textContent = attachment.pending
        ? 'Download and verify'
        : 'Download';
    } else {
      action.textContent = 'Unavailable';
    }
    if (preview) {
      card.append(preview);
    }
    card.append(name, action);
    article.append(card);
  }

  if (!message.deletedForEveryone && message.reactions?.length > 0) {
    const grouped = new Map();
    for (const reaction of message.reactions) {
      const current = grouped.get(reaction.emoji) ?? {
        count: 0,
        latestAt: 0,
      };
      current.count += 1;
      current.latestAt = Math.max(current.latestAt, reaction.sentAt);
      grouped.set(reaction.emoji, current);
    }
    const reactions = document.createElement('div');
    reactions.className = 'message-reactions';
    reactions.setAttribute('aria-label', 'Message reactions');
    for (const [emoji, reaction] of [...grouped].sort(
      (left, right) => right[1].latestAt - left[1].latestAt
    )) {
      const chip = document.createElement('button');
      chip.className = 'message-reaction';
      chip.type = 'button';
      chip.title = `Toggle ${emoji} reaction · ${reaction.count} ${
        reaction.count === 1 ? 'reaction' : 'reactions'
      }`;
      chip.setAttribute('aria-label', chip.title);
      chip.textContent = `${emoji}${
        reaction.count === 1 ? '' : ` ${reaction.count}`
      }`;
      if (failedActionKinds.has('reaction')) {
        chip.disabled = true;
        chip.title = 'Retry the failed reaction before reacting again';
        chip.setAttribute('aria-label', chip.title);
      } else {
        chip.addEventListener('click', () => {
          void toggleMessageReaction(message, emoji, chip);
        });
      }
      reactions.append(chip);
    }
    article.append(reactions);
  }

  if (failure && !message.deletedForEveryone) {
    const actions = document.createElement('div');
    actions.className = 'message-failure-actions';
    const status = document.createElement('span');
    status.textContent =
      failure.failedFromPhase === 'recipient'
        ? 'Not delivered'
        : 'Delivered, but device sync failed';
    const retry = document.createElement('button');
    retry.className = 'message-retry-button';
    retry.type = 'button';
    retry.textContent = 'Retry';
    retry.addEventListener('click', () => {
      void retryFailedOutgoing(failure, retry, status);
    });
    actions.append(status, retry);
    article.append(actions);
  }

  if (failedActions.length > 0) {
    const list = document.createElement('ul');
    list.className = 'message-failed-action-list';
    list.setAttribute('aria-label', 'Failed message actions');
    list.append(...failedActions.map(createFailedAction));
    article.append(list);
  }

  if (
    !failure &&
    !failedActionKinds.has('reaction') &&
    !message.deletedForEveryone &&
    message.direction !== 'system' &&
    (activeConversation?.type === 'direct' ||
      activeConversation?.type === 'group')
  ) {
    const picker = document.createElement('details');
    picker.className = 'message-reaction-picker';
    const summary = document.createElement('summary');
    summary.textContent = 'React';
    const choices = document.createElement('div');
    choices.className = 'message-reaction-choices';
    const status = document.createElement('span');
    status.className = 'message-reaction-status';
    status.setAttribute('aria-live', 'polite');
    for (const emoji of ['👍', '❤️', '😂', '😮', '😢', '🙏']) {
      const button = document.createElement('button');
      button.type = 'button';
      button.textContent = emoji;
      button.title = `Toggle ${emoji} reaction`;
      button.setAttribute('aria-label', button.title);
      button.addEventListener('click', () => {
        void toggleMessageReaction(message, emoji, button, status);
      });
      choices.append(button);
    }
    picker.append(summary, choices, status);
    article.append(picker);
  }

  const deleteAge = Date.now() - message.sentAt;
  const canEdit =
    (activeConversation?.type === 'direct' ||
      activeConversation?.type === 'group') &&
    message.direction === 'outgoing' &&
    !message.deletedForEveryone &&
    !failure &&
    !failedActionKinds.has('edit') &&
    Boolean(message.body) &&
    !message.quote &&
    message.attachments.length === 0 &&
    deleteAge >= 0 &&
    deleteAge <= 24 * 60 * 60 * 1000 &&
    ['Sent', 'Delivered', 'Read', 'Viewed'].includes(message.sendStatus);
  if (canEdit) {
    const edit = document.createElement('button');
    edit.className = 'message-edit-button';
    edit.type = 'button';
    edit.textContent = 'Edit';
    edit.addEventListener('click', () => openMessageEditor(message));
    article.append(edit);
  }
  const canDeleteForEveryone =
    (activeConversation?.type === 'direct' ||
      activeConversation?.type === 'group') &&
    message.direction === 'outgoing' &&
    !message.deletedForEveryone &&
    !failure &&
    !failedActionKinds.has('delete') &&
    deleteAge >= 0 &&
    deleteAge <= 24 * 60 * 60 * 1000 &&
    ['Sent', 'Delivered', 'Read', 'Viewed'].includes(message.sendStatus);
  if (canDeleteForEveryone) {
    const actions = document.createElement('div');
    actions.className = 'message-delete-actions';
    const status = document.createElement('span');
    status.setAttribute('aria-live', 'polite');
    const button = document.createElement('button');
    button.className = 'message-delete-button';
    button.type = 'button';
    button.textContent = 'Delete for everyone';
    button.addEventListener('click', () => {
      if (button.dataset.confirm !== 'true') {
        button.dataset.confirm = 'true';
        button.textContent = 'Confirm delete';
        setTimeout(() => {
          if (button.isConnected && !button.disabled) {
            delete button.dataset.confirm;
            button.textContent = 'Delete for everyone';
          }
        }, 5_000);
        return;
      }
      void deleteMessageForEveryone(message, button, status);
    });
    actions.append(status, button);
    article.append(actions);
  }

  if (
    (activeConversation?.type === 'direct' ||
      activeConversation?.type === 'group') &&
    message.direction !== 'system' &&
    !message.deletedForEveryone &&
    Boolean(message.body)
  ) {
    const reply = document.createElement('button');
    reply.className = 'message-reply-button';
    reply.type = 'button';
    reply.textContent = 'Reply';
    reply.addEventListener('click', () => selectReplyTarget(message));
    article.append(reply);
  }

  const time = document.createElement('time');
  time.dateTime = new Date(message.sentAt).toISOString();
  let sendStatus = message.sendStatus?.toLocaleLowerCase();
  if (failure) {
    sendStatus =
      failure.failedFromPhase === 'recipient' ? 'failed' : 'sync failed';
  }
  time.textContent = `${formatTime(message.sentAt)}${
    message.editedAt ? ' · edited' : ''
  }${sendStatus ? ` · ${sendStatus}` : ''}`;
  article.append(time);
  return article;
}

async function deleteMessageForEveryone(message, button, status) {
  const deleteButton = button;
  const statusLabel = status;
  if (hasFailedAction(message, 'delete')) {
    statusLabel.textContent = 'Retry the failed delete first.';
    return;
  }
  deleteButton.disabled = true;
  statusLabel.textContent = 'Queuing delete…';
  try {
    await api(
      `/api/messages/${encodeURIComponent(message.id)}/delete-for-everyone`,
      { method: 'POST' }
    );
    await refreshConversationsFromLive();
    if (activeConversation?.id === message.conversationId) {
      await loadActiveConversationMessages();
    }
  } catch (error) {
    statusLabel.textContent = error.message;
    delete deleteButton.dataset.confirm;
    deleteButton.textContent = 'Delete for everyone';
    deleteButton.disabled = false;
  }
}

async function toggleMessageReaction(message, buttonEmoji, button, status) {
  const reactionButton = button;
  const statusLabel = status;
  if (hasFailedAction(message, 'reaction')) {
    const messageText = 'Retry the failed reaction first.';
    if (statusLabel) {
      statusLabel.textContent = messageText;
    } else {
      elements['composer-status'].classList.add('composer-status--error');
      elements['composer-status'].textContent = messageText;
    }
    return;
  }
  reactionButton.disabled = true;
  if (statusLabel) {
    statusLabel.textContent = 'Queuing reaction…';
  }
  try {
    await api(`/api/messages/${encodeURIComponent(message.id)}/reaction`, {
      body: JSON.stringify({ emoji: buttonEmoji }),
      method: 'POST',
    });
    if (activeConversation?.id === message.conversationId) {
      await loadActiveConversationMessages();
    }
  } catch (error) {
    if (statusLabel) {
      statusLabel.textContent = error.message;
    } else {
      elements['composer-status'].classList.add('composer-status--error');
      elements['composer-status'].textContent = error.message;
    }
  } finally {
    if (reactionButton.isConnected) {
      reactionButton.disabled = false;
    }
  }
}

async function retryFailedOutgoing(failure, button, status) {
  const retryButton = button;
  const statusLabel = status;
  retryButton.disabled = true;
  statusLabel.textContent = 'Moving back to the encrypted outbox…';
  try {
    await api(`/api/outbox/${encodeURIComponent(failure.id)}/retry`, {
      method: 'POST',
    });
    await Promise.all([
      refreshConversationsFromLive(),
      refreshFailedOutgoing(),
    ]);
    if (activeConversation?.id === failure.conversationId) {
      await loadActiveConversationMessages();
      elements['composer-status'].classList.remove('composer-status--error');
      elements['composer-status'].textContent =
        'Queued again. Relay will retry when Signal is connected.';
    }
  } catch (error) {
    statusLabel.textContent = error.message;
    retryButton.disabled = false;
  }
}

async function openConversation(conversation) {
  stopLocalTyping();
  clearRemoteTyping();
  clearSafetyNumber();
  activeConversation = conversation;
  activeReadWatermark = 0;
  clearReplyTarget();
  clearSelectedAttachment();
  elements['welcome-panel'].hidden = true;
  elements['thread-panel'].hidden = false;
  elements['thread-title'].textContent = conversation.title;
  renderThreadSubtitle();
  elements['safety-number-button'].hidden = conversation.type !== 'direct';
  updateComposerControls();
  elements['message-input'].placeholder = conversation.messageRequest
    ? 'Accept this message request to reply'
    : conversation.type === 'group'
      ? 'Message group'
      : 'Message';
  elements['composer-status'].textContent = conversation.messageRequest
    ? 'Message request pending.'
    : '';
  elements['message-list'].replaceChildren();

  try {
    await loadActiveConversationMessages();
  } catch (error) {
    const notice = document.createElement('p');
    notice.className = 'empty-notice';
    notice.textContent = error.message;
    elements['message-list'].replaceChildren(notice);
    return;
  }
  if (!conversation.messageRequest) {
    try {
      await markConversationRead(conversation);
    } catch {
      return;
    }
  }
}

async function loadActiveConversationMessages() {
  const conversation = activeConversation;
  if (!conversation) {
    return [];
  }
  const page = await api(
    `/api/conversations/${encodeURIComponent(conversation.id)}/messages?limit=100`
  );
  const knownIds = new Set(page.messages.map(message => message.id));
  const failedMessages = getFailedMessagesForConversation(conversation.id)
    .filter(message => !knownIds.has(message.id))
    .map(message => ({
      attachments: [],
      body: message.body,
      conversationId: message.conversationId,
      direction: 'outgoing',
      id: message.id,
      receivedAt: message.receivedAt,
      sendStatus: message.failedFromPhase === 'recipient' ? 'Failed' : 'Sent',
      sentAt: message.sentAt,
    }));
  const messages = [...page.messages, ...failedMessages].sort(
    (left, right) =>
      left.receivedAt - right.receivedAt ||
      left.sentAt - right.sentAt ||
      left.id.localeCompare(right.id)
  );
  if (activeConversation?.id !== conversation.id) {
    return messages;
  }
  elements['message-list'].replaceChildren(...messages.map(createMessage));
  elements['message-list'].scrollTop = elements['message-list'].scrollHeight;
  activeReadWatermark = messages.reduce(
    (highest, message) => Math.max(highest, message.receivedAt),
    activeReadWatermark
  );
  return messages;
}

async function markConversationRead(conversation) {
  if (activeReadWatermark < 1) {
    return;
  }
  const result = await api(
    `/api/conversations/${encodeURIComponent(conversation.id)}/read`,
    {
      body: JSON.stringify({ receivedAt: activeReadWatermark }),
      method: 'POST',
    }
  );
  conversations = conversations.map(item =>
    item.id === result.conversation.id ? result.conversation : item
  );
  if (activeConversation?.id === result.conversation.id) {
    activeConversation = result.conversation;
  }
  renderConversations();
}

async function markConversationReadIfVisible(conversation) {
  if (document.hidden) {
    return;
  }
  try {
    await markConversationRead(conversation);
  } catch {
    return;
  }
}

function applyCoreStatus(status, { preserveProvisioning = false } = {}) {
  registrationRecoveryRequired =
    !status.linked && status.registrationRecoveryRequired === true;
  const connectionLabels = {
    blocked: 'Connected from another desktop',
    connected: 'Signal connected',
    connecting: 'Connecting to Signal…',
    idle: status.linked ? 'Signal connection idle' : 'Core online · not linked',
    'waiting-to-reconnect': 'Reconnecting to Signal…',
  };
  elements['connection-label'].textContent =
    connectionLabels[status.connection] ||
    (status.linked ? 'Private core online' : 'Core online · not linked');
  elements['conversation-count'].textContent = String(status.conversationCount);
  elements['message-count'].textContent = String(status.messageCount);
  elements['app-version'].textContent = status.appVersion;
  elements['new-chat-button'].disabled = !status.linked;
  elements['core-stats'].hidden = false;
  elements['workspace-view'].classList.toggle(
    'workspace--unlinked',
    !status.linked || preserveProvisioning
  );
  elements['provisioning-panel'].hidden =
    status.linked && !preserveProvisioning;
  elements['welcome-title'].textContent = status.linked
    ? 'Your private core is online'
    : 'The encrypted core is ready';
  elements['welcome-copy'].textContent = status.linked
    ? 'Choose a conversation to inspect the server-side Signal database.'
    : 'Link this Relay instance to Signal from your phone. Device keys stay in the encrypted headless core.';

  if (registrationRecoveryRequired) {
    elements['welcome-title'].textContent = 'Link recovery required';
    elements['welcome-copy'].textContent =
      'An earlier device registration did not finish cleanly.';
    renderRegistrationRecovery();
  }
}

async function finishProvisioning(revision) {
  try {
    const [status, result, failed] = await Promise.all([
      api('/api/status'),
      api('/api/conversations'),
      api('/api/outbox/failed'),
    ]);
    if (revision !== provisioningRevision) {
      return;
    }
    conversations = result.conversations;
    failedOutgoing = failed.messages ?? [];
    failedOutgoingActions = failed.actions ?? [];
    failedVerificationSyncs = failed.verificationSyncs ?? [];
    renderConversations();
    applyCoreStatus(status, { preserveProvisioning: true });
    renderProvisioning({ error: null, phase: 'linked' });
  } catch {
    // The successful provisioning status remains actionable if a refresh fails.
  }
}

async function showRecoveryFromCoreStatus(revision) {
  try {
    const status = await api('/api/status');
    if (revision !== provisioningRevision) {
      return true;
    }
    if (status.linked) {
      applyCoreStatus(status);
      return true;
    }
    if (status.registrationRecoveryRequired === true) {
      applyCoreStatus(status);
      return true;
    }
  } catch {
    return revision !== provisioningRevision;
  }
  return false;
}

async function refreshProvisioningStatus(revision = provisioningRevision) {
  if (registrationRecoveryRequired) {
    renderRegistrationRecovery();
    return;
  }

  try {
    const status = await api('/api/provisioning');
    if (revision !== provisioningRevision) {
      return;
    }
    if (
      status.phase === 'failed' &&
      (await showRecoveryFromCoreStatus(revision))
    ) {
      return;
    }
    renderProvisioning(status);
    if (status.phase === 'linked') {
      await finishProvisioning(revision);
    }
  } catch (error) {
    if (revision === provisioningRevision) {
      renderProvisioning({ error: error.message, phase: 'failed' });
    }
  }
}

async function refreshConversationsFromLive() {
  const result = await api('/api/conversations');
  conversations = result.conversations;
  renderConversations();
  if (activeConversation) {
    activeConversation = conversations.find(
      conversation => conversation.id === activeConversation.id
    );
  }
}

async function refreshFailedOutgoing() {
  const result = await api('/api/outbox/failed');
  failedOutgoing = result.messages ?? [];
  failedOutgoingActions = result.actions ?? [];
  failedVerificationSyncs = result.verificationSyncs ?? [];
  renderConversations();
  if (elements['safety-number-dialog'].open) {
    renderSafetyNumberSyncFailure();
  }
}

async function handleLiveMessage(event) {
  let data;
  try {
    data = JSON.parse(event.data);
  } catch {
    return;
  }
  await Promise.all([refreshConversationsFromLive(), refreshFailedOutgoing()]);
  if (activeConversation?.id === data.conversationId) {
    await loadActiveConversationMessages();
    await markConversationReadIfVisible(activeConversation);
  }
  const status = await api('/api/status');
  applyCoreStatus(status);
}

function startLiveEvents() {
  stopLiveEvents();
  const source = new EventSource('/api/events');
  liveEventSource = source;
  source.addEventListener('status', event => {
    try {
      applyCoreStatus(JSON.parse(event.data));
    } catch {
      // A later status event or full refresh repairs an invalid frame.
    }
  });
  source.addEventListener('conversation', () => {
    void (async () => {
      try {
        await Promise.all([
          refreshConversationsFromLive(),
          refreshFailedOutgoing(),
        ]);
      } catch {
        // A later conversation event or full refresh repairs transient state.
      }
    })();
  });
  source.addEventListener('message', event => {
    void handleLiveMessage(event);
  });
  source.addEventListener('typing', event => {
    try {
      handleRemoteTyping(JSON.parse(event.data));
    } catch {
      // A later authenticated typing event repairs a malformed frame.
    }
  });
  source.addEventListener('reset', () => {
    void loadWorkspace({ restartEvents: false });
  });
  source.addEventListener('error', () => {
    void (async () => {
      try {
        const session = await api('/api/session');
        if (!session.authenticated) {
          lockBrowser();
        }
      } catch {
        // EventSource reconnects automatically after transient network failures.
      }
    })();
  });
}

async function loadWorkspace({ restartEvents = true } = {}) {
  provisioningRevision += 1;
  stopProvisioningPolling();
  showWorkspace();
  const [status, result, failed] = await Promise.all([
    api('/api/status'),
    api('/api/conversations'),
    api('/api/outbox/failed'),
  ]);
  conversations = result.conversations;
  failedOutgoing = failed.messages ?? [];
  failedOutgoingActions = failed.actions ?? [];
  failedVerificationSyncs = failed.verificationSyncs ?? [];
  renderConversations();
  applyCoreStatus(status);

  if (!status.linked && !registrationRecoveryRequired) {
    await refreshProvisioningStatus(provisioningRevision);
  }
  if (restartEvents) {
    startLiveEvents();
  }
  void restorePushSubscription();
}

elements['login-form'].addEventListener('submit', async event => {
  event.preventDefault();
  elements['login-error'].hidden = true;
  const data = new FormData(event.currentTarget);
  try {
    await api('/api/session', {
      method: 'POST',
      body: JSON.stringify({ password: data.get('password') }),
    });
    event.currentTarget.reset();
    await loadWorkspace();
  } catch (error) {
    elements['login-error'].textContent = error.message;
    elements['login-error'].hidden = false;
  }
});

elements['accept-message-request'].addEventListener('click', async () => {
  const conversation = activeConversation;
  if (composerBusy || !conversation?.messageRequest) {
    return;
  }
  composerBusy = true;
  updateComposerControls();
  elements['composer-status'].classList.remove('composer-status--error');
  elements['composer-status'].textContent = 'Accepting message request…';
  try {
    const result = await api(
      `/api/conversations/${encodeURIComponent(conversation.id)}/message-request/accept`,
      { method: 'POST' }
    );
    const index = conversations.findIndex(item => item.id === result.conversation.id);
    if (index >= 0) {
      conversations[index] = result.conversation;
    }
    activeConversation = result.conversation;
    renderConversations();
    renderThreadSubtitle();
    elements['message-input'].placeholder = 'Message';
    elements['composer-status'].textContent =
      'Accepted. Relay is synchronizing this decision to your linked devices.';
  } catch (error) {
    elements['composer-status'].classList.add('composer-status--error');
    elements['composer-status'].textContent = error.message;
  } finally {
    composerBusy = false;
    updateComposerControls();
  }
});

elements['provisioning-recovery-confirm'].addEventListener(
  'click',
  async () => {
    if (!registrationRecoveryRequired) {
      return;
    }

    provisioningRevision += 1;
    const revision = provisioningRevision;
    renderRegistrationRecovery({ busy: true });
    try {
      await api('/api/provisioning/recovery', {
        method: 'POST',
        body: JSON.stringify({ deviceRemoved: true }),
      });
      const status = await api('/api/status');
      if (revision !== provisioningRevision) {
        return;
      }
      applyCoreStatus(status);
      if (registrationRecoveryRequired) {
        renderRegistrationRecovery({
          error:
            'Recovery is still required. Verify that the Relay device was removed from the phone.',
        });
        return;
      }
      if (!status.linked) {
        await refreshProvisioningStatus(revision);
        elements['device-name'].focus();
      }
    } catch (error) {
      if (revision === provisioningRevision) {
        renderRegistrationRecovery({ error: error.message });
      }
    }
  }
);

elements['provisioning-form'].addEventListener('submit', async event => {
  event.preventDefault();
  if (registrationRecoveryRequired) {
    renderRegistrationRecovery();
    return;
  }
  const data = new FormData(event.currentTarget);
  const deviceNameEntry = data.get('deviceName');
  const deviceName =
    typeof deviceNameEntry === 'string' ? deviceNameEntry.trim() : '';
  if (!deviceName) {
    renderProvisioning({
      error: 'Enter a name for this Relay device.',
      phase: 'failed',
    });
    elements['device-name'].focus();
    return;
  }

  provisioningRevision += 1;
  const revision = provisioningRevision;
  stopProvisioningPolling();
  renderProvisioning({ error: null, phase: 'connecting' });
  try {
    const status = await api('/api/provisioning', {
      method: 'POST',
      body: JSON.stringify({ deviceName }),
    });
    if (revision !== provisioningRevision) {
      return;
    }
    if (
      status.phase === 'failed' &&
      (await showRecoveryFromCoreStatus(revision))
    ) {
      return;
    }
    renderProvisioning(status);
    if (status.phase === 'linked') {
      await finishProvisioning(revision);
    }
  } catch (error) {
    if (
      revision === provisioningRevision &&
      !(await showRecoveryFromCoreStatus(revision))
    ) {
      renderProvisioning({ error: error.message, phase: 'failed' });
      elements['device-name'].focus();
    }
  }
});

elements['provisioning-cancel'].addEventListener('click', async () => {
  provisioningRevision += 1;
  const revision = provisioningRevision;
  stopProvisioningPolling();
  renderProvisioning({ error: null, phase: 'cancelling' });
  try {
    const status = await api('/api/provisioning', { method: 'DELETE' });
    if (revision === provisioningRevision) {
      renderProvisioning(status, { cancelled: true });
      elements['device-name'].focus();
    }
  } catch (error) {
    if (revision === provisioningRevision) {
      renderProvisioning({ error: error.message, phase: 'failed' });
    }
  }
});

elements['provisioning-finish'].addEventListener('click', async () => {
  elements['provisioning-finish'].disabled = true;
  try {
    await loadWorkspace();
  } catch {
    elements['provisioning-status'].textContent =
      'Relay is linked, but conversations could not be refreshed yet.';
    elements['provisioning-finish'].disabled = false;
  }
});

elements['logout-button'].addEventListener('click', async () => {
  try {
    await api('/api/session', { method: 'DELETE' });
  } finally {
    lockBrowser();
  }
});

elements['failed-outbox-notice'].addEventListener('click', async () => {
  const failure = getAllFailedOutgoing()[0];
  const conversation = failure
    ? conversations.find(item => item.id === failure.conversationId)
    : undefined;
  if (conversation) {
    await openConversation(conversation);
    if (failedVerificationSyncs.includes(failure)) {
      await openSafetyNumber();
      return;
    }
    const messageId = failure.targetMessageId ?? failure.id;
    const target = Array.from(
      elements['message-list'].querySelectorAll('[data-message-id]')
    ).find(item => item.dataset.messageId === messageId);
    if (target) {
      target.tabIndex = -1;
      target.scrollIntoView({ behavior: 'smooth', block: 'center' });
      target.focus({ preventScroll: true });
    }
  }
});

elements['new-chat-button'].addEventListener('click', () => {
  elements['new-chat-error'].hidden = true;
  elements['new-chat-error'].textContent = '';
  elements['new-chat-dialog'].showModal();
  elements['new-chat-username'].focus();
});

elements['new-chat-cancel'].addEventListener('click', () => {
  elements['new-chat-dialog'].close();
});

elements['edit-message-cancel'].addEventListener('click', () => {
  closeMessageEditor();
});

elements['edit-message-dialog'].addEventListener('cancel', event => {
  event.preventDefault();
  closeMessageEditor();
});

elements['safety-number-button'].addEventListener('click', () => {
  void openSafetyNumber();
});

elements['safety-number-close'].addEventListener('click', () => {
  clearSafetyNumber();
});

elements['safety-number-dialog'].addEventListener('cancel', event => {
  event.preventDefault();
  if (!safetyNumberBusy && !safetyNumberSyncRetryBusy) {
    clearSafetyNumber();
  }
});

elements['safety-number-verify'].addEventListener('click', () => {
  void toggleSafetyNumberVerification();
});

elements['safety-number-sync-retry'].addEventListener('click', () => {
  void retryFailedVerificationSync();
});

elements['edit-message-form'].addEventListener('submit', async event => {
  event.preventDefault();
  const form = event.currentTarget;
  const submit = form.querySelector('button[type="submit"]');
  const target = editingMessage;
  const body = elements['edit-message-input'].value;
  elements['edit-message-error'].hidden = true;
  if (!target || activeConversation?.id !== target.conversationId) {
    closeMessageEditor();
    return;
  }
  if (hasFailedAction(target, 'edit')) {
    elements['edit-message-error'].textContent =
      'Retry the failed edit before creating another one.';
    elements['edit-message-error'].hidden = false;
    return;
  }
  if (
    body.length === 0 ||
    body.includes('\u0000') ||
    new TextEncoder().encode(body).byteLength > 2 * 1024
  ) {
    elements['edit-message-error'].textContent =
      'Edits must contain between 1 and 2,048 UTF-8 bytes.';
    elements['edit-message-error'].hidden = false;
    return;
  }
  submit.disabled = true;
  elements['edit-message-cancel'].disabled = true;
  try {
    await api(`/api/messages/${encodeURIComponent(target.id)}/edit`, {
      body: JSON.stringify({ body }),
      method: 'POST',
    });
    closeMessageEditor();
    if (activeConversation?.id === target.conversationId) {
      await loadActiveConversationMessages();
    }
    await refreshConversationsFromLive();
  } catch (error) {
    elements['edit-message-error'].textContent = error.message;
    elements['edit-message-error'].hidden = false;
  } finally {
    submit.disabled = false;
    elements['edit-message-cancel'].disabled = false;
  }
});

elements['new-chat-form'].addEventListener('submit', async event => {
  event.preventDefault();
  const submit = event.currentTarget.querySelector('button[type="submit"]');
  const username = elements['new-chat-username'].value.trim();
  const phoneNumber = elements['new-chat-phone'].value.trim();
  elements['new-chat-error'].hidden = true;
  if (Boolean(username) === Boolean(phoneNumber)) {
    elements['new-chat-error'].textContent =
      'Enter exactly one username or phone number.';
    elements['new-chat-error'].hidden = false;
    return;
  }
  submit.disabled = true;
  try {
    const result = await api('/api/conversations/resolve', {
      body: JSON.stringify(username ? { username } : { phoneNumber }),
      method: 'POST',
    });
    conversations = [
      result.conversation,
      ...conversations.filter(item => item.id !== result.conversation.id),
    ];
    renderConversations();
    elements['conversation-count'].textContent = String(conversations.length);
    elements['new-chat-form'].reset();
    elements['new-chat-dialog'].close();
    await openConversation(result.conversation);
  } catch (error) {
    elements['new-chat-error'].textContent = error.message;
    elements['new-chat-error'].hidden = false;
  } finally {
    submit.disabled = false;
  }
});

elements['back-button'].addEventListener('click', () => {
  stopLocalTyping();
  clearRemoteTyping();
  closeMessageEditor();
  clearSafetyNumber();
  activeConversation = undefined;
  activeReadWatermark = 0;
  clearReplyTarget();
  clearSelectedAttachment();
  updateComposerControls();
  elements['thread-panel'].hidden = true;
  elements['safety-number-button'].hidden = true;
  elements['welcome-panel'].hidden = false;
});

document.addEventListener('visibilitychange', () => {
  if (document.hidden) {
    stopLocalTyping();
  }
  if (activeConversation) {
    void markConversationReadIfVisible(activeConversation);
  }
});

elements['attachment-button'].addEventListener('click', () => {
  if (
    !composerBusy &&
    (activeConversation?.type === 'direct' ||
      activeConversation?.type === 'group')
  ) {
    elements['attachment-input'].click();
  }
});

elements['attachment-input'].addEventListener('change', event => {
  const [file] = event.currentTarget.files;
  if (file) {
    selectAttachment(file);
  } else {
    clearSelectedAttachment();
  }
});

elements['attachment-remove'].addEventListener('click', () => {
  if (composerBusy) {
    return;
  }
  clearSelectedAttachment();
  elements['composer-status'].textContent = '';
  elements['attachment-button'].focus();
});

elements['reply-cancel'].addEventListener('click', () => {
  if (!composerBusy) {
    clearReplyTarget({ focus: true });
  }
});

elements['message-input'].addEventListener('input', () => {
  updateLocalTyping();
});

elements['message-input'].addEventListener('blur', () => {
  stopLocalTyping();
});

elements.composer.addEventListener('submit', async event => {
  event.preventDefault();
  if (composerBusy) {
    return;
  }
  const conversation = activeConversation;
  const input = elements['message-input'];
  const body = input.value;
  const attachment = selectedAttachment;
  const replyTarget = replyingTo;
  if (
    !conversation ||
    (conversation.type !== 'direct' && conversation.type !== 'group') ||
    (body.length === 0 && !attachment)
  ) {
    return;
  }
  if (new TextEncoder().encode(body).byteLength > 2 * 1024) {
    elements['composer-status'].textContent = attachment
      ? 'Attachment captions are limited to 2 KiB.'
      : 'Text messages are limited to 2 KiB for now.';
    elements['composer-status'].classList.add('composer-status--error');
    return;
  }
  stopLocalTyping();
  composerBusy = true;
  updateComposerControls();
  elements['composer-status'].classList.remove('composer-status--error');
  elements['composer-status'].textContent = attachment
    ? `Uploading ${attachment.name || 'attachment'} to Relay…`
    : 'Saving to the encrypted outbox…';
  try {
    let request;
    if (attachment) {
      request = {
        body: attachment,
        headers: {
          'Content-Type': attachment.type || 'application/octet-stream',
          'X-Relay-Caption': encodeURIComponent(body),
          'X-Relay-Filename': encodeURIComponent(attachment.name),
        },
        method: 'POST',
      };
    } else {
      request = {
        body: JSON.stringify({
          body,
          ...(replyTarget ? { replyToMessageId: replyTarget.id } : {}),
        }),
        method: 'POST',
      };
    }
    const result = await api(
      `/api/conversations/${encodeURIComponent(conversation.id)}/messages`,
      request
    );
    clearSelectedAttachment();
    clearReplyTarget();
    input.value = '';
    elements['composer-status'].textContent =
      `${attachment ? 'Attachment' : 'Message'} queued. Relay will retry until Signal accepts it.`;
    if (activeConversation?.id === conversation.id) {
      const existing = Array.from(
        elements['message-list'].querySelectorAll('[data-message-id]')
      ).some(item => item.dataset.messageId === result.message.id);
      if (!existing) {
        elements['message-list'].append(createMessage(result.message));
      }
      elements['message-list'].scrollTop =
        elements['message-list'].scrollHeight;
    }
    await refreshConversationsFromLive();
  } catch (error) {
    elements['composer-status'].textContent = error.message;
    elements['composer-status'].classList.add('composer-status--error');
  } finally {
    composerBusy = false;
    updateComposerControls();
    if (activeConversation?.id === conversation.id && !attachment) {
      input.focus();
    }
  }
});

function supportsPushNotifications() {
  return (
    'Notification' in window &&
    'PushManager' in window &&
    'serviceWorker' in navigator
  );
}

function notificationsEnabled() {
  return (
    localStorage.getItem(NOTIFICATIONS_ENABLED_KEY) === 'true' &&
    Notification.permission === 'granted'
  );
}

function updateNotificationButton() {
  if (!supportsPushNotifications()) {
    elements['notification-button'].hidden = true;
    elements['notification-status'].hidden = true;
    return;
  }
  const enabled = notificationsEnabled();
  const button = elements['notification-button'];
  button.disabled = notificationBusy;
  button.hidden = false;
  if (notificationBusy) {
    button.textContent = 'Updating alerts…';
  } else if (Notification.permission === 'denied') {
    button.textContent = 'Alerts blocked';
  } else if (enabled && notificationError) {
    button.textContent = 'Repair alerts';
  } else {
    button.textContent = enabled ? 'Disable alerts' : 'Enable alerts';
  }
  elements['notification-status'].textContent = notificationError;
  elements['notification-status'].hidden = notificationError.length === 0;
}

function decodeApplicationServerKey(value) {
  const padding = '='.repeat((4 - (value.length % 4)) % 4);
  const encoded = `${value}${padding}`
    .replaceAll('-', '+')
    .replaceAll('_', '/');
  const decoded = atob(encoded);
  return Uint8Array.from(decoded, character => character.codePointAt(0));
}

function applicationServerKeysMatch(subscription, expected) {
  const current = subscription.options.applicationServerKey;
  if (!current) {
    return false;
  }
  const bytes = new Uint8Array(current);
  return (
    bytes.byteLength === expected.byteLength &&
    bytes.every((value, index) => value === expected[index])
  );
}

function serializePushSubscription(subscription) {
  const value = subscription.toJSON();
  if (
    typeof value.endpoint !== 'string' ||
    typeof value.keys?.auth !== 'string' ||
    typeof value.keys.p256dh !== 'string'
  ) {
    throw new Error('The browser returned an invalid push subscription.');
  }
  return {
    endpoint: value.endpoint,
    expirationTime: value.expirationTime ?? null,
    keys: {
      auth: value.keys.auth,
      p256dh: value.keys.p256dh,
    },
  };
}

async function deleteServerPushSubscription(endpoint) {
  await api('/api/push/subscriptions', {
    body: JSON.stringify({ endpoint }),
    method: 'DELETE',
  });
}

async function synchronizePushSubscription({ allowSubscribe }) {
  const registration = await navigator.serviceWorker.ready;
  const { publicKey } = await api('/api/push/public-key', {
    headers: { 'X-Relay-Request': 'same-origin' },
  });
  if (typeof publicKey !== 'string') {
    throw new Error('Relay returned an invalid Web Push public key.');
  }
  const applicationServerKey = decodeApplicationServerKey(publicKey);
  let subscription = await registration.pushManager.getSubscription();
  if (
    subscription &&
    !applicationServerKeysMatch(subscription, applicationServerKey)
  ) {
    try {
      await deleteServerPushSubscription(subscription.endpoint);
    } catch {
      // Unsubscribing makes the old endpoint return 404/410 for server cleanup.
    }
    await subscription.unsubscribe();
    subscription = undefined;
  }
  if (!subscription) {
    if (!allowSubscribe) {
      throw new Error('Browser alerts need to be enabled again.');
    }
    subscription = await registration.pushManager.subscribe({
      applicationServerKey,
      userVisibleOnly: true,
    });
  }
  await api('/api/push/subscriptions', {
    body: JSON.stringify(serializePushSubscription(subscription)),
    method: 'POST',
  });
}

async function restorePushSubscription() {
  if (
    notificationBusy ||
    !supportsPushNotifications() ||
    localStorage.getItem(NOTIFICATIONS_ENABLED_KEY) !== 'true'
  ) {
    return;
  }
  if (Notification.permission !== 'granted') {
    localStorage.setItem(NOTIFICATIONS_ENABLED_KEY, 'false');
    notificationError =
      'Browser notification permission was removed. Enable it in site settings.';
    updateNotificationButton();
    return;
  }
  try {
    await synchronizePushSubscription({ allowSubscribe: true });
    notificationError = '';
  } catch (error) {
    notificationError =
      error instanceof Error ? error.message : 'Unable to restore alerts.';
  }
  updateNotificationButton();
}

async function enablePushNotifications() {
  const permission =
    Notification.permission === 'granted'
      ? 'granted'
      : await Notification.requestPermission();
  if (permission !== 'granted') {
    throw new Error(
      permission === 'denied'
        ? 'Notifications are blocked in browser site settings.'
        : 'Notification permission was not granted.'
    );
  }
  await synchronizePushSubscription({ allowSubscribe: true });
  localStorage.setItem(NOTIFICATIONS_ENABLED_KEY, 'true');
}

async function disablePushNotifications() {
  const registration = await navigator.serviceWorker.ready;
  const subscription = await registration.pushManager.getSubscription();
  let serverError;
  if (subscription) {
    try {
      await deleteServerPushSubscription(subscription.endpoint);
    } catch (error) {
      serverError = error;
    }
    await subscription.unsubscribe();
  }
  localStorage.setItem(NOTIFICATIONS_ENABLED_KEY, 'false');
  if (serverError) {
    throw new Error(
      'Alerts are disabled locally. Relay will remove the expired endpoint after its next rejected delivery.'
    );
  }
}

elements['notification-button'].addEventListener('click', async () => {
  if (notificationBusy || !supportsPushNotifications()) {
    return;
  }
  notificationBusy = true;
  notificationError = '';
  updateNotificationButton();
  try {
    if (notificationsEnabled()) {
      await disablePushNotifications();
    } else {
      await enablePushNotifications();
    }
  } catch (error) {
    notificationError =
      error instanceof Error ? error.message : 'Unable to update alerts.';
  } finally {
    notificationBusy = false;
    updateNotificationButton();
  }
});

function handleServiceWorkerMessage(event) {
  if (event.data?.type !== PUSH_SUBSCRIPTION_CHANGED) {
    return;
  }
  void restorePushSubscription();
}

if ('serviceWorker' in navigator) {
  navigator.serviceWorker.addEventListener(
    'message',
    handleServiceWorkerMessage
  );
  void navigator.serviceWorker.register('/sw.js', { type: 'module' });
}

window.addEventListener('beforeinstallprompt', event => {
  event.preventDefault();
  installPrompt = event;
  elements['install-button'].hidden = false;
});

elements['install-button'].addEventListener('click', async () => {
  if (!installPrompt) {
    return;
  }
  await installPrompt.prompt();
  installPrompt = undefined;
  elements['install-button'].hidden = true;
});

async function initialize() {
  updateNotificationButton();
  try {
    const session = await api('/api/session');
    if (session.authenticated) {
      await loadWorkspace();
    } else {
      showLogin();
    }
  } catch {
    showLogin();
  }
}

void initialize();
