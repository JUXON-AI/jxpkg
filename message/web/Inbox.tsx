import { useRef, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { RiChat1Line, RiUserLine, RiMegaphoneLine } from "@remixicon/react";
import {
  NotificationCenter,
  type NotificationCenterItem,
  type NotificationCenterTab,
} from "./notification-center";
import { useMessageDetail } from "./MessagePreview";
import { Button } from "@/components/base/buttons/button";
import { useMessageClient, useMessages } from "./client";

export function Inbox({ uin, unread }: { uin: string; unread?: number }) {
  const { messageKey } = useMessageClient();
  const panel = useRef<HTMLDivElement>(null);
  const [tab, setTab] = useState<NotificationCenterTab>("all");
  const [history, setHistory] = useState<string[]>([]);
  const { openMessage, detail } = useMessageDetail(uin);
  const cache = useQueryClient();
  const page = useMessages(uin, "inbox", { before: history.at(-1), filter: tab === "all" ? undefined : tab });
  const next = page.data?.next;
  const items = page.data?.items ?? [];
  const today = new Date();
  const yesterday = new Date();
  yesterday.setDate(today.getDate() - 1);
  const notifications = items.map<NotificationCenterItem>((item) => {
    const date = new Date(item.visible_from);
    const group =
      date.toDateString() === today.toDateString()
        ? "今天"
        : date.toDateString() === yesterday.toDateString()
          ? "昨天"
          : date.toLocaleDateString("zh-CN", { dateStyle: "long" });
    const direct = item.audience === "selected";
    return {
      id: item.id,
      title: item.title,
      description: item.body,
      group,
      timestamp: date.toLocaleTimeString("zh-CN", { hour: "2-digit", minute: "2-digit" }),
      category: item.message_type + (item.audience === "all" ? " · 群发" : " · 定向"),
      unread: !item.read_at,
      icon: item.event ? RiChat1Line : direct ? RiUserLine : RiMegaphoneLine,
      status: item.event ? "success" : direct ? "neutral" : "information",
    };
  });
  const changePage = (cursors: string[]) => {
    setHistory(cursors);
    panel.current?.scrollIntoView({ block: "start" });
  };
  return (
    <>
      <NotificationCenter
        ref={panel}
        className="mx-auto scroll-mt-4"
        tab={tab}
        unreadCount={unread}
        notifications={notifications}
        onTabChange={(nextTab) => {
          setTab(nextTab);
          setHistory([]);
        }}
        refreshing={page.isFetching}
        onRefresh={() => void cache.invalidateQueries({ queryKey: messageKey(uin) })}
        emptyMessage={
          page.isPending
            ? "正在加载…"
            : page.isError
              ? "读取失败，请刷新重试。"
              : history.length
                ? "本页已无消息"
                : tab === "unread"
                  ? "没有未读消息"
                  : "暂无消息"
        }
        onOpen={(id) => {
          const item = items.find((row) => row.id === id);
          if (item) openMessage(item);
        }}
      >
        {(history.length > 0 || next) && (
          <div className="flex items-center justify-between p-3">
            <Button
              size="small"
              variant="secondary"
              disabled={!history.length}
              onClick={() => changePage(history.slice(0, -1))}
            >
              上一页
            </Button>
            <span className="text-caption-1-medium text-text-secondary">第 {history.length + 1} 页</span>
            <Button
              size="small"
              variant="secondary"
              disabled={!next}
              onClick={() => next && changePage([...history, next])}
            >
              下一页
            </Button>
          </div>
        )}
      </NotificationCenter>
      {detail}
    </>
  );
}
