import { DragStrip } from "@multica/views/platform";
import { MulticaIcon } from "@multica/ui/components/common/multica-icon";
import { Button } from "@multica/ui/components/ui/button";
import { ExternalLink } from "lucide-react";

function requireRuntimeAppUrl(): string {
  const runtimeConfig = window.desktopAPI.runtimeConfig;
  if (!runtimeConfig.ok) {
    throw new Error(
      "Invariant violated: DesktopLoginPage rendered before App accepted runtime config",
    );
  }
  return runtimeConfig.config.appUrl;
}

export function DesktopLoginPage() {
  const webUrl = requireRuntimeAppUrl();
  const handleLarkLogin = () => {
    const url = new URL("/api/auth/lark/authorize", webUrl);
    url.searchParams.set("platform", "desktop");
    url.searchParams.set("next", "/");
    window.desktopAPI.openExternal(
      url.toString(),
    );
  };

  return (
    <div className="flex h-screen flex-col">
      <DragStrip />
      <div className="flex flex-1 flex-col items-center justify-center gap-6 px-8 text-center">
        <MulticaIcon bordered size="lg" />
        <div className="space-y-2">
          <h1 className="text-2xl font-semibold tracking-normal">
            Sign in to Multica
          </h1>
          <p className="max-w-sm text-sm text-muted-foreground">
            Continue in your browser with Lark / Feishu. Multica Desktop will
            reopen automatically after sign-in.
          </p>
        </div>
        <Button onClick={handleLarkLogin} className="gap-2">
          <ExternalLink className="size-4" />
          Sign in with Lark
        </Button>
      </div>
    </div>
  );
}
