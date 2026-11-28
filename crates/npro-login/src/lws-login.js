// npro-login: who is logged in, shown on a guarded page.
//
// The page loads this beside itself and calls
// renderLwsLoginStatus('the-id-of-a-div').  It asks the page's guard
// who is there (.lws-login-status), and shows their name with a way
// out, or a way in.  Nothing here is markup made of text: what the
// status says is only ever a text node.
'use strict';
(function () {
  var timer = 0;

  function el(tag, cls, text) {
    var e = document.createElement(tag);
    e.className = cls;
    if (text) {
      e.textContent = text;
    }
    return e;
  }

  function styled() {
    if (document.getElementById('lws-login-css')) {
      return;
    }
    var l = document.createElement('link');
    l.id = 'lws-login-css';
    l.rel = 'stylesheet';
    l.href = 'lws-login.css';
    document.head.appendChild(l);
  }

  async function asked() {
    try {
      var r = await fetch('.lws-login-status',
                          { credentials: 'same-origin', cache: 'no-store' });
      return r.ok ? await r.json() : null;
    } catch (e) {
      return null;
    }
  }

  function someone(box, st, id) {
    var admin = st.is_admin || st.grant_level >= 2;
    box.appendChild(el('strong', 'lws-login-identity' +
                       (admin ? ' lws-login-admin' : ''), st.identity));
    if (!st.has_grant) {
      box.appendChild(el('span', 'lws-login-err', 'login lacks grant'));
    }
    var out = el('button', 'lws-login-btn lws-login-logout', 'Logout');
    out.type = 'button';
    out.addEventListener('click', async function () {
      out.disabled = true;
      try {
        await fetch('.lws-login-logout',
                    { method: 'POST', credentials: 'same-origin' });
      } catch (e) {
        // shown as it then is, below
      }
      render(id);
    });
    box.appendChild(out);
    // when the session ends, look again
    var left = st.exp - st.server_now;
    if (left > 0 && left < 2592000) {
      timer = setTimeout(render, (left + 1) * 1000, id);
    }
  }

  function nobody(box, st) {
    box.appendChild(el('span', 'lws-login-nobody', 'Not logged in'));
    if (st.login_url) {
      var a = el('a', 'lws-login-btn', 'Login');
      a.href = st.login_url + '?back=' +
               encodeURIComponent(location.pathname + location.search);
      box.appendChild(a);
    }
  }

  async function render(id) {
    var div = document.getElementById(id);
    if (!div) {
      return;
    }
    styled();
    var st = await asked();
    var box = el('div', 'lws-login-box');
    clearTimeout(timer);
    if (!st) {
      box.appendChild(el('span', 'lws-login-err', 'Login status unavailable'));
      timer = setTimeout(render, 60000, id);
    } else if (st.logged_in) {
      someone(box, st, id);
    } else {
      nobody(box, st);
    }
    div.replaceChildren(box);
  }

  window.renderLwsLoginStatus = render;
})();
