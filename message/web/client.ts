import { useQuery } from "@tanstack/react-query";
import { createContext, useContext } from "react";

export type MessageTemplate = {
  id: string;
  message_type: string;
  name: string;
  title_template: string;
  body_template: string;
  default_audience: "selected" | "all";
  default_audience_scope: "existing" | "future";
  default_ttl_hours: number;
};

export type MessageItem = {
  event?: string;
  reference?: string;
  id: string;
  message_type: string;
  title: string;
  body: string;
  audience: "selected" | "all";
  audience_scope: "existing" | "future";
  publisher_uin: string;
  publish_at: string;
  visible_from: string;
  visible_until?: string;
  read_at?: string;
  recipient_count?: number;
};

export type MessagePage = {
  items?: MessageItem[];
  next?: string;
  unread: number;
  templates?: MessageTemplate[];
  recipients?: string[];
};

export interface MessageClient {
  messageKey: (uin: string) => readonly string[];
  query: (input: MessageOptions & { view: string }, signal: AbortSignal) => Promise<MessagePage>;
  read: (id: string) => Promise<unknown>;
  publish: (input: {
    operation_key: string;
    template_id: string;
    variables: Record<string, string>;
    audience: "all" | "selected";
    recipients: string[];
    audience_scope?: "future" | "existing";
    permanent: boolean;
    publish_at?: string;
    visible_from?: string;
    visible_until?: string;
  }) => Promise<{ id: string; recipient_count?: number }>;
  clientKey: () => string;
  displayDate: (timestamp: string) => string;
  labels: Record<string, string>;
  isInvalid: (error: unknown) => boolean;
  viewAll: () => void;
  action?: (item: MessageItem) => { label: string; open: () => void } | undefined;
}

const Client = createContext<MessageClient | null>(null);
export const MessageProvider = Client.Provider;
export function useMessageClient() {
  const client = useContext(Client);
  if (!client) throw new Error("Missing MessageProvider");
  return client;
}
export const broadcastScope = { existing: "仅发布时已有用户", future: "包含后续注册用户" } as const;

type MessageOptions = { before?: string; message_id?: string; filter?: "unread" | "broadcast" | "selected" };

export function useMessages(
  uin: string,
  view: "inbox" | "sent" | "templates" | "unread" | "recipients",
  options: MessageOptions = {},
) {
  const { query, messageKey } = useMessageClient();
  return useQuery({
    queryKey: [...messageKey(uin), view, options],
    queryFn: ({ signal }) => query({ view, ...options }, signal),
    enabled: !!uin,
    retry: false,
    staleTime: view === "unread" ? 20_000 : 0,
    refetchInterval: view === "templates" || view === "recipients" ? false : 30_000,
  });
}
