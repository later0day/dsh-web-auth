/**
 * The self-contained login page. One inline-CSS HTML document with a
 * username/password form and a hidden nonce field; it references no external
 * assets, so it needs no additional public routes and renders under the same
 * strict Content-Security-Policy the route sets. The nonce is emitted into a
 * hidden field and an optional error banner is shown; both interpolated values
 * are HTML-escaped.
 * @module @deepseek-ai/dsh-web-auth/login-page
 */

import { NONCE_FIELD } from './nonce.ts'

// Outline from the DSH web app's public/favicon.svg. Inline for the anonymous login route.
const whaleOutline = 'M48.8354 10.0479C48.3232 9.79199 48.1025 10.2798 47.8032 10.5278C47.7007 10.6079 47.6143 10.7119 47.5273 10.8076C46.7793 11.624 45.9048 12.1597 44.7622 12.0957C43.0923 12 41.666 12.5356 40.4058 13.8398C40.1377 12.2319 39.2476 11.272 37.8926 10.6558C37.1836 10.3359 36.4668 10.0156 35.9702 9.31982C35.6235 8.82373 35.5293 8.27197 35.356 7.72754C35.2456 7.3999 35.1353 7.06396 34.7651 7.00781C34.3633 6.94385 34.2056 7.2876 34.0479 7.57568C33.418 8.75195 33.1733 10.0479 33.1973 11.3599C33.2524 14.312 34.4736 16.6641 36.8999 18.3359C37.1758 18.5278 37.2466 18.7197 37.1597 19C36.9946 19.5757 36.7974 20.1357 36.624 20.7119C36.5137 21.0801 36.3486 21.1597 35.9624 21C34.6309 20.4321 33.481 19.5918 32.4644 18.5757C30.7393 16.8721 29.1792 14.9917 27.2334 13.52C26.7764 13.1758 26.3193 12.856 25.8467 12.5518C23.8618 10.584 26.1069 8.96777 26.627 8.77588C27.1704 8.57568 26.8159 7.8877 25.0591 7.896C23.3022 7.90381 21.6953 8.50391 19.647 9.30371C19.3477 9.42383 19.0322 9.51172 18.7095 9.58398C16.8501 9.22363 14.9199 9.14355 12.9033 9.37598C9.10596 9.80762 6.07275 11.6396 3.84326 14.7681C1.16455 18.5278 0.53418 22.7998 1.30664 27.2559C2.11768 31.9521 4.46582 35.8398 8.07373 38.8799C11.8159 42.0322 16.1255 43.5762 21.041 43.2803C24.0269 43.104 27.3516 42.6963 31.1016 39.4561C32.0469 39.936 33.0396 40.1279 34.686 40.272C35.9546 40.3921 37.1758 40.208 38.1211 40.0078C39.6021 39.688 39.4995 38.2881 38.9639 38.0322C34.623 35.9678 35.5762 36.8081 34.71 36.1279C36.9155 33.4639 40.2402 30.6958 41.54 21.728C41.6426 21.0161 41.5557 20.5679 41.54 19.9917C41.5322 19.6396 41.6108 19.5039 42.0049 19.4639C43.0923 19.3359 44.1479 19.0317 45.1167 18.4878C47.9292 16.9199 49.064 14.3438 49.3315 11.2559C49.3711 10.7837 49.3237 10.2959 48.8354 10.0479ZM24.3262 37.8398C20.1196 34.4639 18.0791 33.3521 17.2358 33.3999C16.4482 33.4482 16.5898 34.3682 16.7632 34.9678C16.9443 35.5601 17.1812 35.9683 17.5117 36.4878C17.7402 36.832 17.8979 37.3442 17.2832 37.728C15.9282 38.584 13.5728 37.4399 13.4624 37.3838C10.7207 35.7358 8.42822 33.5601 6.81348 30.584C5.25342 27.7197 4.34766 24.6479 4.19775 21.3677C4.1582 20.5757 4.38672 20.2959 5.15869 20.1519C6.17529 19.96 7.22314 19.9199 8.23926 20.0718C12.5327 20.7119 16.1885 22.6719 19.2529 25.7759C21.002 27.5439 22.3252 29.6558 23.6885 31.7202C25.1377 33.9121 26.6978 36 28.6831 37.7119C29.3843 38.312 29.9434 38.7681 30.479 39.104C28.8643 39.2881 26.1699 39.3281 24.3262 37.8398ZM26.3433 24.6001C26.3433 24.248 26.6191 23.9678 26.9658 23.9678C27.0444 23.9678 27.1152 23.9839 27.1782 24.0078C27.2651 24.04 27.3438 24.0879 27.4067 24.1602C27.5171 24.272 27.5801 24.4321 27.5801 24.6001C27.5801 24.9521 27.3042 25.2319 26.9575 25.2319C26.6108 25.2319 26.3433 24.9521 26.3433 24.6001ZM32.6064 27.8799C32.2046 28.0479 31.8027 28.1919 31.4165 28.208C30.8179 28.2397 30.1641 27.9922 29.8096 27.688C29.2583 27.2158 28.8643 26.9521 28.6987 26.1279C28.6279 25.7759 28.6675 25.2319 28.7305 24.9199C28.8721 24.248 28.7144 23.8159 28.2495 23.4238C27.8716 23.104 27.3911 23.0161 26.8633 23.0161C26.666 23.0161 26.4849 22.9277 26.3511 22.856C26.1304 22.7441 25.9492 22.4639 26.1226 22.1201C26.1777 22.0078 26.4458 21.7358 26.5088 21.688C27.2256 21.272 28.0527 21.4077 28.8169 21.7197C29.5259 22.0161 30.0615 22.5601 30.834 23.3281C31.6216 24.2559 31.7632 24.5117 32.2124 25.208C32.5669 25.752 32.8901 26.312 33.1104 26.9521C33.2446 27.3521 33.0713 27.6802 32.6064 27.8799Z'

function escapeHtml(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;')
}

/**
 * Render the login page.
 * @param nonce - the CSRF nonce for this render.
 * @param error - optional error message shown above the form.
 * @returns the complete HTML document.
 */
export function renderLoginPage(nonce: string, error?: string): string {
  const banner = error === undefined
    ? ''
    : `<p class="error" role="alert">${escapeHtml(error)}</p>`
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sign in · DeepSeek Harness</title>
<style>
  :root {
    color-scheme: light;
    /* Standalone login mirrors ui-theme/design-platform.css and onboarding.css. */
    --canvas: #f5f7fb;
    --paper: #fff;
    --ink: #172137;
    --muted: #55647b;
    --line: #aab6c8;
    --field: #fbfcff;
    --action: #3964fe;
    --on-action: #fff;
    --hover: #2e53df;
    --focus: #4176e6;
    --water: #e4edfd;
    --ripple: #b7c8fe;
    --error-bg: #fef2f2;
    --error-ink: #982525;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    min-height: 100vh;
    min-height: 100svh;
    display: grid;
    place-items: center;
    padding: 32px 16px;
    font: 16px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif;
    background: radial-gradient(ellipse at 50% 28%, var(--water), transparent 64%), var(--canvas);
    color: var(--ink);
  }
  main {
    width: min(100%, 26rem);
    overflow: hidden;
    border: 1px solid color-mix(in srgb, var(--line) 42%, transparent);
    border-radius: 24px;
    background: var(--paper);
    box-shadow: 0 18px 52px -30px #182e6245;
  }
  header { position: relative; padding: 24px 24px 0; text-align: center; }
  .sea {
    display: grid;
    place-items: center;
    height: 124px;
    position: relative;
    isolation: isolate;
  }
  .sea::before, .sea::after {
    content: "";
    position: absolute;
    z-index: -1;
    bottom: 0;
    width: 160px;
    height: 25px;
    border: 1px solid color-mix(in srgb, var(--ripple) 50%, transparent);
    border-radius: 50%;
  }
  .sea::after { width: 96px; height: 13px; bottom: 6px; background: var(--water); }
  .whale { display: block; width: 124px; height: 124px; color: var(--action); }
  .brand { margin: 19px 0 4px; color: var(--muted); font-size: 14px; font-weight: 600; }
  h1 { margin: 0; font-size: 32px; line-height: 1.2; letter-spacing: -.04em; }
  form { display: grid; gap: 18px; padding: 28px clamp(24px, 5vw, 40px) 36px; }
  .credentials {
    overflow: hidden;
    border: 1px solid color-mix(in srgb, var(--line) 68%, var(--paper));
    border-radius: 16px;
    background: var(--field);
    box-shadow: 0 1px 2px #17213708;
  }
  .field {
    position: relative;
    display: block;
    color: var(--muted);
    cursor: text;
  }
  .field + .field::before {
    content: "";
    position: absolute;
    top: 0; inset-inline: 16px;
    height: 1px;
    background: color-mix(in srgb, var(--line) 48%, var(--paper));
    pointer-events: none;
  }
  .field input {
    display: block;
    width: 100%; min-width: 0; height: 64px;
    padding: 23px 16px 5px 50px;
    border: 0; border-radius: 0;
    background: transparent; color: var(--ink);
    font: inherit; font-size: 16px;
  }
  .field input:focus {
    background: color-mix(in srgb, var(--focus) 5%, var(--field));
    outline: 2px solid var(--focus); outline-offset: -2px;
  }
  .field:first-child input { border-radius: 15px 15px 0 0; }
  .field:last-child input { border-radius: 0 0 15px 15px; }
  .field-icon {
    position: absolute; left: 18px; top: 23px;
    width: 18px; height: 18px;
    fill: none; stroke: currentColor; stroke-width: 1.6;
    stroke-linecap: round; stroke-linejoin: round; pointer-events: none;
  }
  .field-name {
    position: absolute; left: 50px; top: 10px;
    font-size: 12px; line-height: 16px; font-weight: 550;
    pointer-events: none;
  }
  .field input:placeholder-shown:not(:focus) ~ .field-name {
    top: 22px; font-size: 15px; line-height: 20px; font-weight: 450;
  }
  .field:focus-within { color: var(--ink); }
  .field:focus-within .field-icon { color: var(--focus); }
  @media (prefers-reduced-motion: no-preference) {
    .field-name { transition: top 140ms ease, font-size 140ms ease; }
  }
  button:focus-visible { outline: 2px solid var(--focus); outline-offset: 2px; }
  button {
    width: 100%; min-height: 48px; padding: 11px 14px; border-radius: 12px; font: inherit;
    margin-top: 4px; border: 1px solid transparent;
    background: var(--action); color: var(--on-action); font-weight: 650; cursor: pointer;
  }
  button:hover, button:active { background: var(--hover); }
  .error { margin: 0; padding: 10px 14px; border-radius: 10px; background: var(--error-bg); color: var(--error-ink); overflow-wrap: anywhere; }
  @media (prefers-color-scheme: dark) {
    :root {
      color-scheme: dark;
      --canvas: #151517; --paper: #232324; --ink: #f5f7fa; --muted: #b2bccb;
      --line: #707887; --field: #292a2d; --action: #7aaaff; --on-action: #151517;
      --hover: #b7c8fe; --focus: #7aaaff; --water: #283142; --ripple: #4868b2;
      --error-bg: #422526; --error-ink: #ffc5c5;
    }
  }
  @media (max-height: 600px) {
    body { padding-block: 12px; }
    header { padding-top: 12px; }
    .sea, .whale { height: 80px; }
    .brand { margin-top: 10px; }
    form { padding-block: 18px 24px; }
  }
</style>
</head>
<body>
<main aria-labelledby="login-title">
  <header>
    <div class="sea" aria-hidden="true">
      <svg class="whale" viewBox="0 0 50 50" fill="currentColor" focusable="false"><path d="${whaleOutline}"/></svg>
    </div>
    <p class="brand">DeepSeek Harness</p>
    <h1 id="login-title">Sign in</h1>
  </header>
  <form method="post" action="/auth/login">
    ${banner}
    <div class="credentials">
      <label class="field">
        <input name="username" autocomplete="username" autocapitalize="none" spellcheck="false" placeholder=" " required>
        <svg class="field-icon" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><circle cx="12" cy="8" r="3.25"/><path d="M4.5 20v-1a7.5 6 0 0 1 15 0v1"/></svg>
        <span class="field-name">Username</span>
      </label>
      <label class="field">
        <input name="password" type="password" autocomplete="current-password" placeholder=" " required>
        <svg class="field-icon" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><rect x="4.5" y="10" width="15" height="11" rx="3"/><path d="M8 10V7a4 4 0 0 1 8 0v3m-4 5v2"/></svg>
        <span class="field-name">Password</span>
      </label>
    </div>
    <input type="hidden" name="${NONCE_FIELD}" value="${escapeHtml(nonce)}">
    <button type="submit">Sign in</button>
  </form>
</main>
</body>
</html>
`
}
