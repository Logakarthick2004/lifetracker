(() => {
  const loginForm = document.getElementById('login-form');
  const registerForm = document.getElementById('register-form');
  const description = document.getElementById('auth-description');
  const loginSwitch = document.getElementById('login-switch');
  const registerSwitch = document.getElementById('register-switch');

  function showForm(register) {
    loginForm.hidden = register;
    registerForm.hidden = !register;
    loginSwitch.hidden = register;
    registerSwitch.hidden = !register;
    description.textContent = register
      ? 'Create a private account. Existing LifeTracker data in this browser will be imported.'
      : 'Sign in to access your private account and sync your data.';
  }

  async function submit(form, endpoint, payload, errorId) {
    const button = form.querySelector('button[type="submit"]');
    const error = document.getElementById(errorId);
    button.disabled = true;
    error.textContent = '';
    try {
      const response = await fetch(endpoint, {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const result = await response.json();
      if (!response.ok) throw new Error(result.error || 'Unable to continue.');
      window.location.replace('/index.html');
    } catch (reason) {
      error.textContent = reason.message || 'Unable to connect. Please try again.';
    } finally {
      button.disabled = false;
    }
  }

  document.getElementById('show-register').addEventListener('click', () => showForm(true));
  document.getElementById('show-login').addEventListener('click', () => showForm(false));

  loginForm.addEventListener('submit', event => {
    event.preventDefault();
    submit(loginForm, '/api/auth/login', {
      email: document.getElementById('login-email').value,
      password: document.getElementById('login-password').value,
    }, 'login-error');
  });

  registerForm.addEventListener('submit', event => {
    event.preventDefault();
    const data = {};
    for (let index = 0; index < localStorage.length; index++) {
      const key = localStorage.key(index);
      if (!key || !key.startsWith('lt_') || key === 'lt_build') continue;
      const raw = localStorage.getItem(key);
      try { data[key] = JSON.parse(raw); }
      catch { data[key] = raw; }
    }
    submit(registerForm, '/api/auth/register', {
      email: document.getElementById('register-email').value,
      password: document.getElementById('register-password').value,
      profileName: document.getElementById('register-name').value,
      data,
    }, 'register-error');
  });
})();
