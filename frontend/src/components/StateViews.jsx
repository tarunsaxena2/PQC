// The three states every page needs besides "data": loading, error (with a retry), and empty.
export function Loading({ text = "Loading..." }) {
  return <p className="text-slate-500" role="status">{text}</p>;
}

export function ErrorBox({ message, onRetry }) {
  return (
    <div role="alert" className="mb-4 flex items-center justify-between rounded bg-red-50 px-3 py-2 text-sm text-red-700">
      <span>{message}</span>
      {onRetry && (
        <button type="button" onClick={onRetry} className="underline">
          Try again
        </button>
      )}
    </div>
  );
}

export function EmptyState({ children }) {
  return <p className="rounded border border-dashed border-slate-300 bg-white p-6 text-center text-slate-500">{children}</p>;
}
