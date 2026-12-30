// The entry of "Try it": the app with an engine of made-up cards. ui/try/index.html loads it.
import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { Look } from '../Look';
import './bar.css';
import { App } from '../App';
import { createTryEngine } from './engine';
import { tryOutfit } from './outfit';

const made = createTryEngine();
const root = document.getElementById('root');
if (!root) throw new Error('no root element');
createRoot(root).render(
  <StrictMode>
    <Look>
      <App engine={made.engine} outfit={tryOutfit(made)} />
    </Look>
  </StrictMode>,
);
