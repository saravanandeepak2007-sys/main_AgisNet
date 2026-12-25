import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react';
import type { ApiStatus } from './types';
import { errorMessage, getApiStatus } from './api';


interface AppContextValue {
  token: string;
  apiStatus: ApiStatus | null;
  apiError: string | null;
  setToken: (value: string) => void;
  refreshStatus: () => Promise<void>;
}

const AppContext = createContext<AppContextValue | null>(null);

export function AppProvider({ children }: { children: ReactNode }) {
  const [token, setTokenState] = useState('');
  const [apiStatus, setApiStatus] = useState<ApiStatus | null>(null);
  const [apiError, setApiError] = useState<string | null>(null);

  const setToken = useCallback((value: string) => {
    setTokenState(value);
  }, []);

  const refreshStatus = useCallback(async () => {
    if (!token) {
      setApiStatus(null);
      setApiError('Add your operator-issued access token to connect to the API.');
      return;
    }
    try {
      const status = await getApiStatus(token);
      setApiStatus(status);
      setApiError(null);
    } catch (error) {
      setApiStatus(null);
      setApiError(errorMessage(error));
    }
  }, [token]);

  useEffect(() => {
    void refreshStatus();
  }, [refreshStatus]);

  const value = useMemo(() => ({
    token, apiStatus, apiError, setToken, refreshStatus,
  }), [token, apiStatus, apiError, setToken, refreshStatus]);

  return <AppContext.Provider value={value}>{children}</AppContext.Provider>;
}

export function useApp() {
  const value = useContext(AppContext);
  if (!value) throw new Error('useApp must be used inside AppProvider');
  return value;
}
