/**
 * Console loading state.
 *
 * Every console route renders on the server with the caller's session, so a
 * navigation is a real round trip. Without a loading boundary the browser kept
 * the previous page on screen with no indication anything was happening, which
 * is what made navigation feel frozen. This ships the moment the link is
 * followed (and lets Next prefetch the shell), while the data render finishes.
 *
 * The skeleton mirrors the console page frame — header, stats row, list — so the
 * layout does not jump when the real content replaces it.
 */
export default function ConsoleLoading() {
  return (
    <div aria-busy="true" aria-live="polite" className="max-w-5xl">
      <span className="sr-only">Loading console page…</span>

      <div className="animate-pulse motion-reduce:animate-none">
        <div className="h-2.5 w-28 rounded-sm bg-white/[0.07]" />
        <div className="mt-4 h-7 w-64 rounded-sm bg-white/[0.1]" />
        <div className="mt-3 h-3 w-full max-w-2xl rounded-sm bg-white/[0.05]" />
        <div className="mt-2 h-3 w-2/3 max-w-xl rounded-sm bg-white/[0.05]" />

        <div className="mt-7 grid grid-cols-2 gap-3 lg:grid-cols-4">
          {[0, 1, 2, 3].map((key) => (
            <div key={key} className="panel p-4">
              <div className="h-2 w-16 rounded-sm bg-white/[0.06]" />
              <div className="mt-3 h-6 w-12 rounded-sm bg-white/[0.11]" />
            </div>
          ))}
        </div>

        <div className="mt-6 panel divide-y divide-hairline">
          {[0, 1, 2, 3, 4].map((key) => (
            <div key={key} className="flex items-center justify-between gap-4 px-4 py-4">
              <div className="min-w-0 flex-1">
                <div className="h-3 w-1/2 rounded-sm bg-white/[0.08]" />
                <div className="mt-2 h-2.5 w-1/3 rounded-sm bg-white/[0.05]" />
              </div>
              <div className="h-5 w-16 rounded-sm bg-white/[0.06]" />
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
