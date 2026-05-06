import { create } from "zustand";
import type { User, StorageAdapter } from "../types";
import { identify as identifyAnalytics, resetAnalytics } from "../analytics";
import { ApiError, type ApiClient } from "../api/client";
import { setCurrentWorkspace } from "../platform/workspace-storage";

export interface AuthStoreOptions {
  api: ApiClient;
  storage: StorageAdapter;
  onLogin?: () => void;
  onLogout?: () => void;
  /** When true, rely on HttpOnly sid cookies (web). When false, the runtime
   *  authenticates via a long-lived PAT stashed in storage (desktop / CLI). */
  cookieAuth?: boolean;
}

export interface AuthState {
  user: User | null;
  isLoading: boolean;

  initialize: () => Promise<void>;
  /**
   * Persist a PAT (mul_…) and resolve the matching user. Used by the
   * desktop / CLI handoff flow after redeem nonce → PAT. Web sessions
   * never call this — the HttpOnly sid cookie is set by the OAuth
   * callback before the SPA boots.
   */
  loginWithPAT: (token: string) => Promise<User>;
  logout: () => void;
  setUser: (user: User) => void;
  refreshMe: () => Promise<void>;
}

export function createAuthStore(options: AuthStoreOptions) {
  const { api, storage, onLogin, onLogout, cookieAuth } = options;

  return create<AuthState>((set) => ({
    user: null,
    isLoading: true,

    initialize: async () => {
      if (cookieAuth) {
        // Web: the HttpOnly sid cookie is sent automatically. Auth
        // bootstrap (the global wrapper) is responsible for redirecting
        // to /api/auth/lark/authorize when getMe returns 401; this store
        // just records the result.
        try {
          const user = await api.getMe();
          set({ user, isLoading: false });
        } catch {
          set({ user: null, isLoading: false });
        }
        return;
      }

      // Native client (desktop / CLI): the PAT is in local storage.
      const token = storage.getItem("multica_token");
      if (!token) {
        set({ isLoading: false });
        return;
      }

      api.setToken(token);

      try {
        const user = await api.getMe();
        set({ user, isLoading: false });
      } catch (err) {
        // Only clear stored credentials on a genuine 401 — transient
        // network issues should not log the user out. The actual cleanup
        // (storage.removeItem) is handled upstream by ApiClient.handleUnauthorized;
        // here we only reset the in-memory user + workspace state.
        if (err instanceof ApiError && err.status === 401) {
          setCurrentWorkspace(null, null);
        }
        set({ user: null, isLoading: false });
      }
    },

    loginWithPAT: async (token: string) => {
      storage.setItem("multica_token", token);
      api.setToken(token);
      const user = await api.getMe();
      onLogin?.();
      identifyAnalytics(user.id, { email: user.email ?? undefined, name: user.name });
      set({ user, isLoading: false });
      return user;
    },

    logout: () => {
      if (cookieAuth) {
        // Best-effort server-side session destroy; the cookie is HttpOnly
        // so this is the only way to evict it.
        api.logout().catch(() => {});
      }
      storage.removeItem("multica_token");
      api.setToken(null);
      setCurrentWorkspace(null, null);
      resetAnalytics();
      onLogout?.();
      set({ user: null });
    },

    setUser: (user: User) => {
      set({ user });
    },

    refreshMe: async () => {
      const user = await api.getMe();
      set({ user });
    },
  }));
}
