// The look around the app: the theme for MUI, and the order of the style layers. The entry of the page puts it around App.
import type { ReactNode } from 'react';
import CssBaseline from '@mui/material/CssBaseline';
import GlobalStyles from '@mui/material/GlobalStyles';
import { StyledEngineProvider, ThemeProvider } from '@mui/material/styles';
import './look.css';
import './draw/draw.css';
import { theme } from './theme';

const layerOrder = <GlobalStyles styles="@layer theme, base, mui, components, utilities;" />;

/** Light or dark is an attribute of the page, set by public/scheme.js. MUI starts from it and stores nothing. */
const modeOfPage = () => (document.documentElement.hasAttribute('data-dark') ? 'dark' : 'light');

export function Look({ children }: { children: ReactNode }) {
  return (
    <StyledEngineProvider enableCssLayer>
      {layerOrder}
      <ThemeProvider theme={theme} defaultMode={modeOfPage()} storageManager={null}>
        <CssBaseline />
        {children}
      </ThemeProvider>
    </StyledEngineProvider>
  );
}
