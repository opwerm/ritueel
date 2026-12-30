// The entry of the program's own page, inside the window that ritueel opens. ui/program/index.html loads it. This is the one
// file of the app that uses the network of the browser, and behind that network is only ritueel (internal/window).
import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { Look } from '../Look';
import { createProgramEngine } from './engine';
import { Program } from './Program';

const program = createProgramEngine({ ask: (path, how) => fetch(path, how) });
const root = document.getElementById('root');
if (!root) throw new Error('no root element');
program.start();
window.addEventListener('pagehide', program.end);
createRoot(root).render(
  <StrictMode>
    <Look>
      <Program program={program} />
    </Look>
  </StrictMode>,
);
