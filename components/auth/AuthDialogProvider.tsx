"use client";

import { createContext, useCallback, useContext, useMemo, useRef, useState } from "react";

import { AuthModal, type AuthMode } from "@/components/auth/AuthModal";

export type AuthRequest = {
  mode?: Exclude<AuthMode, "sent-confirm" | "sent-reset">;
  /** Where to continue after a successful sign-in. */
  next?: string;
  /** Runs after authentication, on the page that opened the dialog. */
  onAuthenticated?: () => void;
};

type AuthDialogContextValue = {
  openAuth: (request?: AuthRequest) => void;
  closeAuth: () => void;
};

const AuthDialogContext = createContext<AuthDialogContextValue | null>(null);

export function useAuthDialog(): AuthDialogContextValue {
  const context = useContext(AuthDialogContext);
  if (!context) {
    throw new Error("useAuthDialog must be used inside AuthDialogProvider.");
  }
  return context;
}

/**
 * Holds one auth dialog for the whole public site, so every CTA (the scanner,
 * the header, a deep link) opens the same working form instead of sending the
 * visitor to a dead end.
 */
export function AuthDialogProvider({ children }: { children: React.ReactNode }) {
  const [request, setRequest] = useState<AuthRequest | null>(null);
  const [generation, setGeneration] = useState(0);
  const callbackRef = useRef<AuthRequest["onAuthenticated"]>(undefined);

  const openAuth = useCallback((next?: AuthRequest) => {
    callbackRef.current = next?.onAuthenticated;
    setRequest({
      mode: next?.mode ?? "signin",
      next: next?.next,
    });
    setGeneration((value) => value + 1);
  }, []);

  const closeAuth = useCallback(() => {
    callbackRef.current = undefined;
    setRequest(null);
  }, []);

  const value = useMemo(() => ({ openAuth, closeAuth }), [openAuth, closeAuth]);

  return (
    <AuthDialogContext.Provider value={value}>
      {children}
      <AuthModal
        key={generation}
        open={request !== null}
        initialMode={request?.mode ?? "signin"}
        next={request?.next}
        onClose={closeAuth}
        onAuthenticated={() => {
          const callback = callbackRef.current;
          callbackRef.current = undefined;
          callback?.();
        }}
      />
    </AuthDialogContext.Provider>
  );
}
