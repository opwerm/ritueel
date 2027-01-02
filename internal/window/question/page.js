'use strict';
// The script of the question page. It sends each key press to the program at once and keeps none of them: a field for a
// secret holds one dummy character for each character that the program has. It counts, so it can say that an entry is empty,
// too short or too long while the person can still correct it. The program judges every answer itself.
(() => {
  const { number, kind, rest } = document.body.dataset;
  const said = document.getElementById('said');
  const list = document.getElementById('end');
  const buttons = [...document.querySelectorAll('button')];
  const shownAt = performance.now();
  // The program takes at most this many bytes. Of a longer text it gets the beginning, which it refuses as too long.
  const most = 4096;
  let over = false;
  let read = !list;

  // The second click of a double click can land on the page that came after the first one.
  const settled = () => performance.now() - shownAt > 400;
  const send = (...words) => window.ritueel([number, ...words].join(' '));
  const hex = (text) => Array.from(new TextEncoder().encode(text), (b) => b.toString(16).padStart(2, '0')).join('');

  // Says at a field what is wrong with it, or takes that away.
  const complain = (field, text) => {
    const problem = document.getElementById(`${field.id}-problem`);
    problem.querySelector('span').textContent = text;
    problem.hidden = !text;
    if (text) field.setAttribute('aria-invalid', 'true');
    else field.removeAttribute('aria-invalid');
  };

  // A field for a secret. "at" is its place on the page.
  const watchSecret = (field, at) => {
    const { least, most: longest, none, short, long } = field.dataset;
    let count = 0;
    let composing = false;

    const show = () => {
      field.value = 'x'.repeat(count);
      field.setSelectionRange(count, count);
    };
    const clear = () => {
      send('clear', at);
      count = 0;
    };
    const allSelected = () => count > 0 && field.selectionStart === 0 && field.selectionEnd === field.value.length;

    const add = (text) => {
      // A field of one line takes no line breaks: a copied line often ends with one.
      const characters = Array.from(text.replace(/[\r\n]+/g, ''));
      if (over || characters.length === 0) return;
      if (allSelected()) clear();
      const sent = characters.slice(0, most + 1);
      send('add', at, hex(sent.join('')));
      count += characters.length;
      show();
      if (characters.length > 1) {
        said.textContent =
          'That came in one piece, so the browser holds a whole copy of it, and the clipboard may hold one too. Typing it key by key makes no such copy.';
      }
    };

    const remove = (how) => {
      if (over || count === 0) return;
      if (allSelected() || how.includes('Word') || how.includes('Line')) {
        clear();
      } else if (how === 'deleteContentBackward') {
        send('back', at);
        count -= 1;
      }
      show();
    };

    field.addEventListener('beforeinput', (e) => {
      // An input program writes into the field itself. Its text is taken when it is ready.
      if (e.inputType === 'insertCompositionText') return;
      e.preventDefault();
      if (e.inputType.startsWith('delete')) remove(e.inputType);
      else if (e.data) add(e.data);
    });
    field.addEventListener('compositionstart', () => {
      if (allSelected()) clear();
      composing = true;
    });
    field.addEventListener('compositionend', (e) => {
      composing = false;
      show();
      add(e.data);
    });
    for (const [name, from] of [['paste', 'clipboardData'], ['drop', 'dataTransfer']]) {
      field.addEventListener(name, (e) => {
        e.preventDefault();
        add(e[from].getData('text/plain'));
      });
    }
    // What is typed goes to the end. So the cursor stays there, unless everything is selected.
    document.addEventListener('selectionchange', () => {
      if (!composing && document.activeElement === field && field.selectionStart !== count && !allSelected()) {
        field.setSelectionRange(count, count);
      }
    });

    return {
      field,
      composing: () => composing,
      count: () => count,
      // Whether the entry can be sent as ready. It costs nothing to find that out here: no card is asked.
      fits: () => {
        let problem = '';
        if (count === 0) problem = none;
        else if (count < Number(least)) problem = short;
        else if (Number(longest) > 0 && count > Number(longest)) problem = long;
        complain(field, problem);
        return !problem;
      },
    };
  };

  const secrets = [...document.querySelectorAll('.secret')].map(watchSecret);
  const name = kind === 'plan' ? document.getElementById('field') : null;
  const fields = name ? [name] : secrets.map((s) => s.field);
  // The yes to a deletion is typed: nothing is pasted or dropped into it.
  if (name && name.dataset.nopaste !== undefined) {
    for (const way of ['paste', 'drop']) name.addEventListener(way, (e) => e.preventDefault());
  }

  const end = (...words) => {
    if (over || !settled()) return;
    over = true;
    send(...words);
    for (const b of buttons) b.disabled = true;
    for (const f of fields) {
      f.value = '';
      f.disabled = true;
    }
  };

  // A plan can be longer than the window. Until the end of its list was on the screen, the field takes no text, because the
  // first key would move the page down to the field, past the list.
  const watchList = () => {
    const button = document.getElementById('yes');
    const wait = (waiting) => {
      read = !waiting;
      if (name) name.readOnly = waiting;
      button.setAttribute('aria-disabled', String(waiting));
    };
    wait(true);
    new IntersectionObserver((seen, observer) => {
      const now = seen.some((e) => e.isIntersecting);
      for (const words of document.querySelectorAll('.unread')) words.hidden = now;
      if (!now) return;
      observer.disconnect();
      wait(false);
      said.textContent = '';
    }).observe(list);
  };

  const sendSecrets = () => {
    if (secrets.some((s) => s.composing())) return;
    const wrong = secrets.filter((s) => !s.fits());
    if (wrong.length > 0) wrong[0].field.focus();
    else end('done', ...secrets.map((s) => s.count()));
  };

  const yes = () => {
    if (over) return;
    if (!read) {
      said.textContent = 'Read to the end first.';
    } else if (kind === 'form') {
      sendSecrets();
    } else if (kind === 'step') {
      end('go');
    } else if (name.value.trim() === '') {
      complain(name, name.dataset.none);
      name.focus();
    } else {
      end('yes', hex(name.value));
    }
  };

  // The key Enter in a field goes to the next one while that one is empty, and answers in the last one.
  const enter = (at) => {
    const next = secrets[at + 1];
    if (!next || next.count() > 0) yes();
    else if (!secrets[at].composing() && secrets[at].fits()) next.field.focus();
  };

  // The question has ended. The window goes back when nobody types any more.
  const waitForRest = () => {
    let timer = 0;
    const again = () => {
      clearTimeout(timer);
      timer = setTimeout(() => send('rest'), Number(rest));
    };
    for (const event of ['keydown', 'keyup', 'paste']) document.addEventListener(event, again);
    again();
  };

  const press = (id, act) => {
    document.getElementById(id)?.addEventListener('click', (e) => {
      if (e.detail < 2) act();
    });
  };
  press('no', () => end('no'));
  press('yes', yes);
  press('leave', () => end('leave'));

  history.scrollRestoration = 'manual';
  if (list) watchList();
  if (rest) waitForRest();
  fields.forEach((field, at) => {
    field.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && !e.repeat && !e.isComposing) {
        e.preventDefault();
        enter(at);
      }
    });
  });
  // Without a field the heading gets the focus and not a button: Enter and the space bar of a person who types on after the
  // question before press nothing. A plan opens at its top, whatever its length.
  (fields[0] ?? document.querySelector('h1')).focus({ preventScroll: !!list });
})();
