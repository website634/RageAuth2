"use client";

import { useEffect, useState } from "react";
import { FaDiscord } from "react-icons/fa6";
import { HiCheckCircle, HiExclamationTriangle, HiLockClosed } from "react-icons/hi2";
import { PlainAdminPage } from "../components/plain-admin-page";
import { Button } from "@/components/ui/button";
import { adminApiFetch } from "@/lib/extra-api";

type ChallengeInfo = {
  discord_user_id: string;
  guild_id: string;
  discord_username: string;
  created_at: string;
};

type ApprovedSession = ChallengeInfo & {
  expires_at: string;
  selected_application_id: string | null;
};

type State =
  | { status: "loading" }
  | { status: "idle" }
  | { status: "ready"; challenge: ChallengeInfo }
  | { status: "approving"; challenge: ChallengeInfo }
  | { status: "approved"; session: ApprovedSession }
  | { status: "error"; message: string };

function errorMessage(error: unknown) {
  if (!(error instanceof Error)) return "Unable to validate this Discord request.";
  try {
    const parsed = JSON.parse(error.message) as { detail?: string };
    return parsed.detail || error.message;
  } catch {
    return error.message;
  }
}

export default function DiscordBotApprovalPage() {
  const [challengeToken, setChallengeToken] = useState("");
  const [state, setState] = useState<State>({ status: "loading" });

  useEffect(() => {
    const token = window.location.hash.slice(1);
    window.history.replaceState(null, "", window.location.pathname);
    if (token.length < 32) {
      setState({ status: "idle" });
      return;
    }
    setChallengeToken(token);
    adminApiFetch<ChallengeInfo>("/discord-bot/challenge", {
      method: "POST",
      body: JSON.stringify({ challenge_token: token })
    })
      .then(challenge => setState({ status: "ready", challenge }))
      .catch(error => setState({ status: "error", message: errorMessage(error) }));
  }, []);

  async function approve() {
    if (state.status !== "ready") return;
    const challenge = state.challenge;
    setState({ status: "approving", challenge });
    try {
      const session = await adminApiFetch<ApprovedSession>("/discord-bot/approve", {
        method: "POST",
        body: JSON.stringify({ challenge_token: challengeToken })
      });
      setState({ status: "approved", session });
    } catch (error) {
      setState({ status: "error", message: errorMessage(error) });
    }
  }

  return (
    <PlainAdminPage title="Discord Bot">
      <div className="max-w-2xl">
        <div className="border-b border-[rgb(var(--rage-border))] pb-5">
          <div className="flex items-center gap-3">
            <FaDiscord className="h-7 w-7 text-primary-color" aria-hidden="true" />
            <div>
              <h2 className="text-base font-semibold">Admin authorization</h2>
              <p className="text-sm text-[rgb(var(--rage-muted))]">
                Review the Discord account requesting access.
              </p>
            </div>
          </div>
        </div>

        {state.status === "loading" && (
          <div className="py-8 text-sm text-[rgb(var(--rage-muted))]">Validating request...</div>
        )}

        {state.status === "idle" && (
          <div className="flex items-start gap-3 py-7">
            <HiLockClosed className="h-6 w-6 shrink-0 text-primary-color" aria-hidden="true" />
            <div>
              <h2 className="font-semibold">No pending authorization</h2>
              <p className="mt-1 text-sm text-[rgb(var(--rage-muted))]">
                A Discord approval request will appear here when one is opened.
              </p>
            </div>
          </div>
        )}

        {(state.status === "ready" || state.status === "approving") && (
          <div className="space-y-5 py-6">
            <dl className="grid gap-4 text-sm sm:grid-cols-2">
              <div>
                <dt className="text-[rgb(var(--rage-muted))]">Discord account</dt>
                <dd className="mt-1 font-medium">{state.challenge.discord_username}</dd>
              </div>
              <div>
                <dt className="text-[rgb(var(--rage-muted))]">User ID</dt>
                <dd className="mt-1 break-all font-mono text-xs">{state.challenge.discord_user_id}</dd>
              </div>
              <div>
                <dt className="text-[rgb(var(--rage-muted))]">Server ID</dt>
                <dd className="mt-1 break-all font-mono text-xs">{state.challenge.guild_id}</dd>
              </div>
              <div>
                <dt className="text-[rgb(var(--rage-muted))]">Requested</dt>
                <dd className="mt-1">{new Date(state.challenge.created_at).toLocaleString()}</dd>
              </div>
            </dl>

            <div className="flex items-start gap-2 border-l-2 border-primary-color px-3 py-1 text-sm">
              <HiLockClosed className="mt-0.5 h-4 w-4 shrink-0 text-primary-color" aria-hidden="true" />
              <p>This grants a one-hour admin session. Every action is recorded in Audit Logs.</p>
            </div>

            <div className="flex gap-3">
              <Button type="button" onClick={approve} disabled={state.status === "approving"}>
                <HiCheckCircle className="mr-2 h-4 w-4" aria-hidden="true" />
                {state.status === "approving" ? "Approving..." : "Approve Discord account"}
              </Button>
              <Button type="button" variant="outline" onClick={() => window.close()}>
                Close
              </Button>
            </div>
          </div>
        )}

        {state.status === "approved" && (
          <div className="flex items-start gap-3 py-7">
            <HiCheckCircle className="h-6 w-6 shrink-0 text-emerald-500" aria-hidden="true" />
            <div>
              <h2 className="font-semibold">Discord account authorized</h2>
              <p className="mt-1 text-sm text-[rgb(var(--rage-muted))]">
                Return to Discord. The private login message will update automatically.
              </p>
            </div>
          </div>
        )}

        {state.status === "error" && (
          <div className="flex items-start gap-3 py-7 text-red-600 dark:text-red-400">
            <HiExclamationTriangle className="h-6 w-6 shrink-0" aria-hidden="true" />
            <div>
              <h2 className="font-semibold">Authorization failed</h2>
              <p className="mt-1 text-sm">{state.message}</p>
            </div>
          </div>
        )}
      </div>
    </PlainAdminPage>
  );
}
