// Area "use": how this computer uses a day-to-day card. ritueel gives the commands and names the guides; it changes nothing.
import { area } from '../area';
import { UseLine } from './left';
import { UsePage, UseStep } from './Use';

export const use = area({
  steps: { 'use-card': UseStep },
  pages: { use: UsePage },
  left: { 'use-card': UseLine },
});
