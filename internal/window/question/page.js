'use strict';
// The script of the question page. It sends each key press to the program at once and keeps none of them: the field holds
// one dummy character for each character that the program has. It judges nothing; the program does.
(() => {
  const { number, kind, empty } = document.body.dataset;
  const field = document.getElementById('field');
  const said = document.getElementById('said');
  const buttons = [...document.querySelectorAll('button')];
  const shownAt = performance.now();
  let count = 0;
  let composing = false;
  let over = false;
  let read = kind !== 'plan';

  // The second click of a double click can land on the page that came after the first one.
  const settled = () => performance.now() - shownAt > 400;
  const send = (...words) => window.ritueel([number, ...words].join(' '));
  const hex = (text) => Array.from(new TextEncoder().encode(text), (b) => b.toString(16).padStart(2, '0')).join('');

  const end = (...words) => {
    if (over || !settled()) return;
    over = true;
    send(...words);
    for (const b of buttons) b.disabled = true;
    if (field) {
      field.value = '';
      field.disabled = true;
    }
  };

  const show = () => {
    field.value = 'x'.repeat(count);
    field.setSelectionRange(count, count);
  };
  const clear = () => {
    send('clear');
    count = 0;
  };
  const allSelected = () => count > 0 && field.selectionStart === 0 && field.selectionEnd === field.value.length;

  const add = (text) => {
    // A field of one line takes no line breaks: a copied line often ends with one.
    const characters = Array.from(text.replace(/[\r\n]+/g, ''));
    if (over || characters.length === 0) return;
    if (allSelected()) clear();
    send('add', hex(characters.join('')));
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
      send('back');
      count -= 1;
    }
    show();
  };

  const watchSecret = () => {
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
  };

  // A plan can be longer than the window. Until the end of its list was on the screen, the field takes no text, because the
  // first key would move the page down to the field, past the list.
  const watchPlan = () => {
    const button = document.getElementById('yes');
    const wait = (waiting) => {
      read = !waiting;
      field.readOnly = waiting;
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
    }).observe(document.getElementById('end'));
  };

  const missing = (words) => {
    said.textContent = words;
    field.focus();
  };

  const yes = () => {
    if (composing || over) return;
    if (kind === 'secret') {
      if (count === 0 && !empty) missing('Nothing is typed yet.');
      else end('done', String(count));
    } else if (!read) {
      said.textContent = 'Read the list to its end first.';
    } else if (field.value.trim() === '') {
      missing('Type the name of the root first.');
    } else {
      end('yes', hex(field.value));
    }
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
  if (kind === 'secret') watchSecret();
  if (kind === 'plan') watchPlan();
  if (field) {
    field.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && !e.repeat && !e.isComposing) {
        e.preventDefault();
        yes();
      }
    });
    // A plan opens at its top, whatever its length.
    field.focus({ preventScroll: kind === 'plan' });
  } else {
    buttons[0]?.focus();
  }
})();
