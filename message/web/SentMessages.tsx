import { useState } from "react";
import { Button } from "@/components/base/buttons/button";
import { broadcastScope, useMessageClient, useMessages } from "./client";

export function SentMessages({ uin }: { uin: string }) {
  const { displayDate } = useMessageClient();
  const [history, setHistory] = useState<string[]>([]);
  const [opened, setOpened] = useState<string>();
  const page = useMessages(uin, "sent", { before: history.at(-1) });
  const next = page.data?.next;
  const items = page.data?.items ?? [];
  return (
    <div className="grid gap-3">
      <div className="flex items-center justify-between">
        <h2 className="text-body-medium text-text-primary">我的发布记录</h2>
        <Button size="small" variant="ghost" disabled={page.isFetching} onClick={() => void page.refetch()}>
          刷新
        </Button>
      </div>
      {page.isPending ? (
        <p role="status">正在加载…</p>
      ) : page.isError ? (
        <p role="alert">读取失败，请刷新重试。</p>
      ) : !items.length ? (
        <p className="text-caption-1-regular text-text-secondary">还没有发布记录</p>
      ) : null}
      {items.map((item) => {
        const open = opened === item.id;
        const expired = item.visible_until && Date.parse(item.visible_until) <= Date.now();
        const scheduled = Date.parse(item.visible_from) > Date.now();
        const label = expired ? "已过期" : scheduled ? "待展示" : "展示中";
        return (
          <section key={item.id} className="rounded-sm bg-background-primary-default p-3">
            <button
              type="button"
              className="flex w-full cursor-pointer items-start justify-between gap-3 border-0 bg-transparent p-0 text-left text-text-primary"
              aria-expanded={open}
              onClick={() => setOpened(open ? undefined : item.id)}
            >
              <span className="grid min-w-0 gap-1">
                <strong className="break-all">{item.title}</strong>
                <span className="text-caption-1-regular text-text-secondary">
                  {item.message_type} · {displayDate(item.publish_at)}
                  {item.audience === "all"
                    ? ` · 全体 · ${broadcastScope[item.audience_scope]}`
                    : ` · 指定 ${item.recipient_count} 人`}
                </span>
              </span>
              <span className="shrink-0 text-caption-1-medium text-text-secondary">{label}</span>
            </button>
            {open && (
              <div className="mt-3 grid gap-2">
                <p className="whitespace-pre-wrap break-all">{item.body}</p>
                {item.audience === "selected" && <RecipientList uin={uin} messageID={item.id} />}
                <p className="text-caption-1-regular text-text-secondary">
                  发布人 UIN {item.publisher_uin} · {displayDate(item.visible_from)} 起可见
                  {item.visible_until ? `，至 ${displayDate(item.visible_until)}` : "，长期有效"}
                </p>
              </div>
            )}
          </section>
        );
      })}
      {(history.length > 0 || next) && (
        <div className="flex flex-wrap gap-2">
          <Button
            variant="secondary"
            disabled={!history.length}
            onClick={() => setHistory(history.slice(0, -1))}
          >
            上一页
          </Button>
          <Button variant="secondary" disabled={!next} onClick={() => next && setHistory([...history, next])}>
            下一页
          </Button>
        </div>
      )}
    </div>
  );
}

function RecipientList({ uin, messageID }: { uin: string; messageID: string }) {
  const [history, setHistory] = useState<string[]>([]);
  const page = useMessages(uin, "recipients", { before: history.at(-1), message_id: messageID });
  if (page.isPending) return <p role="status">正在加载…</p>;
  if (page.isError)
    return (
      <Button variant="ghost" onClick={() => void page.refetch()}>
        重新读取收件人
      </Button>
    );
  const next = page.data.next;
  return (
    <>
      <p className="text-caption-1-regular text-text-secondary break-all">
        接收人 UIN · {page.data.recipients?.join("、")}
      </p>
      {(history.length > 0 || next) && (
        <div className="flex flex-wrap gap-2">
          <Button
            size="small"
            variant="secondary"
            disabled={!history.length}
            onClick={() => setHistory(history.slice(0, -1))}
          >
            上一批收件人
          </Button>
          <Button
            size="small"
            variant="secondary"
            disabled={!next}
            onClick={() => next && setHistory([...history, next])}
          >
            下一批收件人
          </Button>
        </div>
      )}
    </>
  );
}
