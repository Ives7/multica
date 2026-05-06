"use client";

import { useRouter } from "next/navigation";
import { useEffect } from "react";

import { useAuthStore } from "@multica/core/auth";
import { useWorkspaceList } from "@multica/core/workspaces";
import { resolvePostAuthDestination } from "@multica/core/workspaces/post-auth";

/**
 * Root route. The unauthenticated path is handled by AuthBootstrap (which
 * has already redirected to /api/auth/lark/authorize when it ran during
 * mount). By the time this component renders, the user is either
 * authenticated or AuthBootstrap is showing its own UI.
 *
 * For authenticated users we replicate the post-login routing decision
 * the previous /login page used to make: pick the most appropriate
 * destination based on workspace membership + onboarding state.
 */
export default function RootPage() {
  const router = useRouter();
  const user = useAuthStore((s) => s.user);
  const { data: workspaces, isFetched } = useWorkspaceList();

  useEffect(() => {
    if (!user || !isFetched) return;
    const dest = resolvePostAuthDestination(workspaces ?? [], !!user.onboardedAt);
    router.replace(dest);
  }, [user, isFetched, workspaces, router]);

  return <div style={{ minHeight: "100vh" }} aria-busy="true" />;
}
