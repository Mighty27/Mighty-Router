/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

export default function App() {
  return (
    <main className="min-h-screen bg-slate-950 text-slate-100 flex items-center justify-center p-6">
      <div className="max-w-lg text-center space-y-2">
        <h1 className="text-xl font-semibold">Personal AI Multi-Key &amp; Custom Router</h1>
        <p className="text-sm text-slate-400">
          Static dashboard is served from <code>public/index.html</code> with Netlify Functions at{' '}
          <code>netlify/functions/chat.mjs</code>.
        </p>
      </div>
    </main>
  );
}
