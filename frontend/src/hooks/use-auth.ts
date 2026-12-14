import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"

import { api, ApiError } from "@/lib/api"
import type { LoginResult, Me, SetupStatus } from "@/lib/types"

export function useSetupStatus() {
  return useQuery({
    queryKey: ["setup"],
    queryFn: () => api.get<SetupStatus>("/setup"),
    staleTime: Infinity,
  })
}

export function useMe() {
  return useQuery({
    queryKey: ["me"],
    queryFn: async () => {
      try {
        return await api.get<Me>("/auth/me")
      } catch (error) {
        if (error instanceof ApiError && error.status === 401) return null
        throw error
      }
    },
    staleTime: 60_000,
  })
}

export function useLogin() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (body: { username: string; password: string }) => api.post<LoginResult>("/auth/login", body),
    // Mit Zwei-Faktor-Anmeldung kommt erst ein Zwischenschritt, noch keine Sitzung.
    onSuccess: (result) => {
      if (!("challenge" in result)) client.setQueryData(["me"], result)
    },
  })
}

export function useSecondFactor() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (body: { challenge: string; code: string }) => api.post<Me>("/auth/login/2fa", body),
    onSuccess: (me) => client.setQueryData(["me"], me),
  })
}

/** Ist der angemeldete Benutzer Administrator? */
export function useIsAdmin() {
  const { data: me } = useMe()
  return me?.role === "admin"
}

/** Darf der angemeldete Benutzer etwas ändern? (Rolle „Nur lesen“ nicht) */
export function useCanEdit() {
  const { data: me } = useMe()
  return !!me && me.role !== "viewer"
}

export function useLogout() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: () => api.post<void>("/auth/logout"),
    onSettled: () => {
      client.clear()
      client.setQueryData(["me"], null)
    },
  })
}
