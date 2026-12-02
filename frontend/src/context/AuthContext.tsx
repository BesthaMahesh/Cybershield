import React, { createContext, useContext, useState, useEffect } from 'react';
import { User, UserRole } from '../types';
import { authApi } from '../services/api';

interface AuthContextType {
  user: User | null;
  token: string | null;
  loading: boolean;
  login: (username: string, password: string) => Promise<void>;
  quickLogin: (role: UserRole) => Promise<void>;
  logout: () => Promise<void>;
  hasRole: (roles: UserRole[]) => boolean;
}

const AuthContext = createContext<AuthContextType | undefined>(undefined);

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [token, setToken] = useState<string | null>(localStorage.getItem('cybershield_token'));
  const [user, setUser] = useState<User | null>(() => {
    try {
      const cached = localStorage.getItem('cybershield_user');
      return cached ? JSON.parse(cached) : null;
    } catch {
      return null;
    }
  });
  const [loading, setLoading] = useState<boolean>(() => {
    const hasToken = !!localStorage.getItem('cybershield_token');
    const hasUser = !!localStorage.getItem('cybershield_user');
    return hasToken && !hasUser;
  });

  useEffect(() => {
    const fetchUser = async () => {
      const storedToken = localStorage.getItem('cybershield_token');
      if (storedToken) {
        try {
          const me = await authApi.getMe();
          setUser(me);
          localStorage.setItem('cybershield_user', JSON.stringify(me));
        } catch (err) {
          console.warn('Invalid or expired token, clearing session.');
          localStorage.removeItem('cybershield_token');
          localStorage.removeItem('cybershield_user');
          setToken(null);
          setUser(null);
        }
      }
      setLoading(false);
    };

    fetchUser();
  }, []);

  const login = async (username: string, password: string) => {
    const data = await authApi.login({ username, password });
    localStorage.setItem('cybershield_token', data.access_token);
    localStorage.setItem('cybershield_user', JSON.stringify(data.user));
    setToken(data.access_token);
    setUser(data.user);
    setLoading(false);
  };

  const quickLogin = async (role: UserRole) => {
    let username = 'soc_analyst';
    if (role === 'ciso_admin' || role === 'ciso') username = 'ciso_admin';
    else if (role === 'incident_responder') username = 'incident_responder';
    else if (role === 'security_manager') username = 'security_manager';

    await login(username, 'CyberShield2026!');
  };

  const logout = async () => {
    try {
      await authApi.logout();
    } catch (e) {
      // Ignore network error on logout
    }
    localStorage.removeItem('cybershield_token');
    localStorage.removeItem('cybershield_user');
    setToken(null);
    setUser(null);
  };

  const hasRole = (roles: UserRole[]): boolean => {
    if (!user) return false;
    if (user.role === 'ciso_admin') return true; // Super admin
    return roles.includes(user.role);
  };

  return (
    <AuthContext.Provider value={{ user, token, loading, login, quickLogin, logout, hasRole }}>
      {children}
    </AuthContext.Provider>
  );
};

export const useAuth = () => {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
};

