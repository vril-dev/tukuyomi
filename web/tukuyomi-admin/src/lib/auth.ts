import { createContext, useContext } from "react";

export type AdminSessionUser = {
  user_id?: number;
  username?: string;
  role?: string;
  must_change_password?: boolean;
};

export type AdminSessionState = {
  authenticated: boolean;
  mode: string;
  expires_at?: string;
  must_change_password?: boolean;
  user?: AdminSessionUser;
};

export type AdminLoginResult = AdminSessionState & {
  mfa_required?: boolean;
  challenge_token?: string;
};

export type AuthContextValue = {
  session: AdminSessionState;
  initialized: boolean;
  loading: boolean;
  login: (identifier: string, password: string) => Promise<AdminLoginResult>;
  verifyMFA: (challengeToken: string, code: string) => Promise<AdminLoginResult>;
  logout: () => Promise<void>;
  refresh: () => Promise<void>;
};

export const defaultSession: AdminSessionState = {
  authenticated: false,
  mode: "none",
};

export const AuthContext = createContext<AuthContextValue | null>(null);

export function useAuth() {
  const value = useContext(AuthContext);
  if (!value) {
    throw new Error("useAuth must be used within AuthProvider");
  }
  return value;
}
