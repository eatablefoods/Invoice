import {
  acceptInvite, AUTH_EVENTS, getSettings, getUser, handleAuthCallback, login,
  logout, onAuthChange, requestPasswordRecovery, signup, updateUser,
} from '@netlify/identity';

const byId = id => document.getElementById(id);
const form = byId('identity-form');

if (form) {
  void startLogin(form);
} else {
  void startAppSession();
}

async function startLogin(form) {
  const fields = form.querySelector('fieldset');
  const email = byId('email');
  const password = byId('password');
  const submit = byId('submit');
  const status = byId('status');
  const labels = {
    login: ['Sign in', 'Sign in'],
    signup: ['Create account', 'Create account'],
    forgot: ['Reset your password', 'Send reset link'],
    invite: ['Accept your invitation', 'Set password and sign in'],
    recovery: ['Choose a new password', 'Save password and sign in'],
  };
  let mode = 'login';
  let inviteToken;
  let canRegister = false;

  function message(text, isError = false) {
    status.textContent = text;
    status.toggleAttribute('data-error', isError);
  }

  function show(next) {
    mode = next;
    const askEmail = ['login', 'signup', 'forgot'].includes(mode);
    const askPassword = mode !== 'forgot';
    byId('form-heading').textContent = labels[mode][0];
    submit.textContent = labels[mode][1];
    byId('email-field').hidden = email.disabled = !askEmail;
    byId('password-field').hidden = password.disabled = !askPassword;
    password.value = '';
    password.minLength = mode === 'login' ? 0 : 8;
    password.autocomplete = mode === 'login' ? 'current-password' : 'new-password';
    byId('register').hidden = mode !== 'login' || !canRegister;
    byId('forgot').hidden = mode !== 'login';
    byId('back').hidden = mode === 'login';
    fields.disabled = false;
    message('');
  }

  byId('forgot').onclick = () => { show('forgot'); email.focus(); };
  byId('register').onclick = () => { show('signup'); email.focus(); };
  byId('back').onclick = async () => {
    fields.disabled = true;
    try {
      if (mode === 'recovery') await logout();
      inviteToken = undefined;
      show('login');
      email.focus();
    } catch {
      message('Could not close the reset session. Try again.', true);
    } finally {
      fields.disabled = false;
    }
  };

  const openApp = () => location.replace('/app');
  form.onsubmit = async event => {
    event.preventDefault();
    fields.disabled = true;
    message('');
    try {
      switch (mode) {
        case 'login':
          await login(email.value.trim(), password.value);
          openApp();
          return;
        case 'signup': {
          const user = await signup(email.value.trim(), password.value);
          if (user.confirmedAt) {
            openApp();
            return;
          }
          show('login');
          message('Check your email for a confirmation link.');
          break;
        }
        case 'forgot':
          await requestPasswordRecovery(email.value.trim());
          show('login');
          message('If an account matches that email, a reset link is on its way.');
          break;
        case 'invite':
          await acceptInvite(inviteToken, password.value);
          openApp();
          return;
        case 'recovery':
          await updateUser({ password: password.value });
          openApp();
          return;
      }
    } catch (error) {
      message(errorMessage(mode, error), true);
    } finally {
      fields.disabled = false;
    }
  };

  try {
    const callback = await handleAuthCallback();
    if (callback?.type === 'invite') {
      inviteToken = callback.token;
      show('invite');
      return;
    }
    if (callback?.type === 'recovery') {
      show('recovery');
      return;
    }
    if (callback?.user || (!new URLSearchParams(location.search).has('signin') && await getUser())) {
      openApp();
      return;
    }
    show('login');
  } catch {
    history.replaceState(null, '', location.pathname + location.search);
    show('login');
    message('This sign-in link could not be used. Sign in or request a new password reset link.', true);
  }

  try {
    canRegister = !(await getSettings()).disableSignup;
    byId('register').hidden = mode !== 'login' || !canRegister;
  } catch {
    if (!status.textContent) message('Could not reach the sign-in service. Try again in a moment.', true);
  }
}

function errorMessage(mode, error) {
  const status = error?.status ?? error?.cause?.status;
  if (status === 429) return 'Too many attempts. Wait a few minutes and try again.';
  if (mode === 'login' && [400, 401, 403, 422].includes(status)) {
    return 'Could not sign in. Check your email and password and confirm your email if needed.';
  }
  if (mode === 'signup') return 'Could not create the account. If you already have an account, sign in or reset your password.';
  if (mode === 'invite' || mode === 'recovery') return 'Could not set the password. Try again or request a new link.';
  return 'Could not reach the sign-in service. Try again in a moment.';
}

async function startAppSession() {
  const button = byId('bOut');
  const leave = () => {
    document.body.classList.add('waitLogin');
    location.replace('/?signin=required');
  };
  onAuthChange(event => { if (event === AUTH_EVENTS.LOGOUT) leave(); });
  addEventListener('pageshow', async event => { if (event.persisted && !await getUser()) leave(); });

  const user = await getUser();
  if (!user) {
    leave();
    return;
  }
  byId('who').textContent = user.name || user.email || '';
  button.hidden = false;
  button.onclick = async () => {
    button.disabled = true;
    try {
      await logout();
    } catch {
      byId('sync').textContent = 'Could not sign out. Try again.';
      button.disabled = false;
    }
  };
}
