"use client";

import type { ComponentType, HTMLAttributes, Ref } from "react";
import {
  RiArrowLeftLine,
  RiCheckboxCircleFill,
  RiErrorWarningFill,
  RiInformationFill,
  RiNotification3Fill,
  RiCheckDoubleLine,
  RiCloudOffLine,
  RiInbox2Line,
  RiMegaphoneLine,
  RiRefreshLine,
  RiUserLine,
} from "@remixicon/react";
import { useTemplateCopy } from "@/components/foundations/template-copy/template-copy";
import { Avatar, type AvatarProps } from "@/components/base/avatar/avatar";
import { Chip } from "@/components/base/badges/chip";
import { Button } from "@/components/base/buttons/button";
import { Skeleton } from "@/components/base/skeleton/skeleton";
import { Tab, TabList, TabPanel, Tabs } from "@/components/base/tabs/tabs";
import { cx } from "@/utils/cx";

export type NotificationCenterTab = "all" | "unread" | "broadcast" | "selected";
export type NotificationCenterStatus = "neutral" | "information" | "success" | "error";

type IconComponent = ComponentType<{
  className?: string;
  "aria-hidden"?: boolean | "true" | "false";
}>;

export type NotificationCenterItem = {
  id: string;
  category: string;
  group: string;
  title: string;
  description: string;
  timestamp: string;
  unread?: boolean;
  status?: NotificationCenterStatus;
  icon?: IconComponent;
  avatar?: Pick<AvatarProps, "src" | "alt" | "initials" | "color">;
};

export interface NotificationCenterProps extends Omit<HTMLAttributes<HTMLDivElement>, "onChange"> {
  notifications: NotificationCenterItem[];
  tab: NotificationCenterTab;
  onTabChange: (tab: NotificationCenterTab) => void;
  onOpen: (id: string) => void;
  onRefresh: () => void;
  refreshing: boolean;
  unreadCount?: number;
  title?: string;
  emptyMessage?: string;
  loading?: boolean;
  failed?: boolean;
  onFirstPage?: () => void;
  emptyHints?: Partial<Record<NotificationCenterTab, string>>;
  ref?: Ref<HTMLDivElement>;
}

const STATUS_ICON: Record<NotificationCenterStatus, IconComponent> = {
  neutral: RiNotification3Fill,
  information: RiInformationFill,
  success: RiCheckboxCircleFill,
  error: RiErrorWarningFill,
};

const tones: Record<NotificationCenterStatus, string> = {
  neutral: "bg-background-tertiary-default text-text-secondary",
  information: "bg-notification-information-background text-notification-information-foreground",
  success: "bg-notification-success-background text-notification-success-foreground",
  error: "bg-notification-error-background text-notification-error-foreground",
};

function NotificationVisual({ item }: { item: NotificationCenterItem }) {
  if (item.avatar) return <Avatar {...item.avatar} size="lg" className="size-10" />;
  const status = item.status ?? "neutral";
  const Icon = item.icon ?? STATUS_ICON[status];
  return (
    <span className={cx("flex size-10 shrink-0 items-center justify-center rounded-full", tones[status])}>
      <Icon className="size-5" aria-hidden />
    </span>
  );
}

const tabs = [
  { id: "all", label: "全部", icon: RiInbox2Line, tone: "text-accent-600", heading: "暂无消息", hint: "有新通知时，会显示在这里。" },
  { id: "unread", label: "未读", icon: RiCheckDoubleLine, tone: "text-status-lime-text", heading: "没有未读消息", hint: "可以在「全部」里回看之前的消息。" },
  { id: "broadcast", label: "群发", icon: RiMegaphoneLine, tone: "text-status-orange-text", heading: "暂无群发消息", hint: "面向全体用户的通知会显示在这里。" },
  { id: "selected", label: "定向", icon: RiUserLine, tone: "text-accent-600", heading: "暂无定向消息", hint: "单独发给你的通知会显示在这里。" },
] as const;

function InboxArtwork({ icon: Icon, tone }: { icon: IconComponent; tone: string }) {
  return (
    <svg aria-hidden viewBox="0 0 160 112" className={cx("w-40", tone)}>
      <g fill="currentColor">
        <circle cx="80" cy="56" r="52" opacity=".06" />
        <path d="M22 30q6 0 6-7 0 7 6 7-6 0-6 7 0-7-6-7M123 18q8 0 8-9 0 9 8 9-8 0-8 9 0-9-8-9" opacity=".65" />
        <circle cx="142" cy="65" r="2.5" opacity=".5" />
        <circle cx="18" cy="78" r="2" opacity=".35" />
      </g>
      <g stroke="currentColor" strokeWidth="1.5" strokeLinejoin="round">
        <path d="M38 52 75 24Q80 20 85 24L122 52V91H38Z" fill="currentColor" fillOpacity=".15" />
        <rect x="51" y="16" width="58" height="68" rx="7" className="fill-background-primary-default" />
        <path d="M38 52 80 77 122 52V91Q122 97 116 97H44Q38 97 38 91Z" className="fill-background-primary-default" />
        <path d="M38 52 80 77 122 52V91Q122 97 116 97H44Q38 97 38 91Z" fill="currentColor" fillOpacity=".22" />
        <path d="M40 95 75 72Q80 69 85 72L120 95Q118 97 115 97H45Q42 97 40 95Z" fill="currentColor" fillOpacity=".2" />
      </g>
      <g transform="translate(66 29)">
        <Icon className="size-7" />
      </g>
    </svg>
  );
}

// The inbox API owns filtering and read receipts across cursor pages.
export function NotificationCenter({
  notifications, tab, onTabChange, onOpen, onRefresh, refreshing, loading, failed,
  onFirstPage, emptyMessage, emptyHints, unreadCount, title = "消息中心", className, ref, children, ...props
}: NotificationCenterProps) {
  const localize = useTemplateCopy();
  const active = tabs.find((entry) => entry.id === tab)!;
  const empty = notifications.length === 0;
  return localize(
    <section ref={ref} aria-label={title} className={cx("flex min-w-0 flex-col gap-4", className)} {...props}>
      <div className="flex items-center justify-between gap-3">
        <h1 className="text-title-1-medium text-text-primary">{title}</h1>
        <Button
          variant="ghost"
          size="small"
          leadingIcon={RiRefreshLine}
          onClick={onRefresh}
          disabled={refreshing}
          aria-label="刷新消息"
          className="text-text-secondary"
        >
          {refreshing ? "刷新中" : "刷新"}
        </Button>
      </div>
      <Tabs
        selectedKey={tab}
        onSelectionChange={(key) => onTabChange(key as NotificationCenterTab)}
        className="gap-0"
      >
        <TabList aria-label="消息筛选" className="gap-1 border-solid border-x-0 border-t-0 sm:gap-4">
          {tabs.map(({ id, label }) => (
            <Tab key={id} id={id} className="gap-1.5 px-2 sm:px-3">
              {label}
              {id === "unread" && !!unreadCount && (
                <Chip variant="caption" color="blue" className="rounded-full py-0">
                  <span aria-hidden>{unreadCount > 99 ? "99+" : unreadCount}</span>
                  <span className="sr-only">{unreadCount} 条未读消息</span>
                </Chip>
              )}
            </Tab>
          ))}
        </TabList>
        <TabPanel id={tab} aria-busy={loading}>
          {loading ? (
            <div className="flex flex-col gap-6 py-6" role="status" aria-label="正在加载消息">
              {[0, 1, 2].map((id) => (
                <div key={id} className="flex items-center gap-3">
                  <Skeleton shape="circle" className="size-10" />
                  <div className="flex flex-1 flex-col gap-2">
                    <Skeleton shape="text" className="h-4 w-1/3" />
                    <Skeleton shape="text" className="h-3 w-2/3" />
                  </div>
                </div>
              ))}
            </div>
          ) : empty ? (
            <div className="flex flex-col items-center gap-5 px-4 py-12 text-center sm:py-24">
              <InboxArtwork icon={failed ? RiCloudOffLine : active.icon} tone={failed ? "text-foreground-icon-error" : active.tone} />
              <div role={failed ? "alert" : "status"} className="flex flex-col gap-1">
                <h2 className="text-title-3-semibold text-text-primary">
                  {failed ? "消息加载失败" : onFirstPage ? "本页已无消息" : emptyMessage ?? active.heading}
                </h2>
                <p className="text-body-regular text-text-secondary">
                  {failed ? "请检查网络连接后重试。" : onFirstPage ? "返回第一页查看最新消息。" : emptyHints?.[tab] ?? active.hint}
                </p>
              </div>
              {failed ? (
                <Button size="small" variant="secondary" leadingIcon={RiRefreshLine} onClick={onRefresh} disabled={refreshing}>
                  重新加载
                </Button>
              ) : onFirstPage || tab !== "all" ? (
                <Button size="small" variant="secondary" leadingIcon={RiArrowLeftLine} onClick={onFirstPage ?? (() => onTabChange("all"))}>
                  {onFirstPage ? "返回第一页" : "查看全部消息"}
                </Button>
              ) : null}
            </div>
          ) : (
            <>
              {failed && <p role="alert" className="pt-4 text-body-regular text-text-error-primary">刷新失败，当前显示上次加载的消息。</p>}
              {notifications.map((item, index) => (
                <div key={item.id}>
                  {notifications[index - 1]?.group !== item.group && (
                    <h2 className="pt-5 pb-2 text-caption-1-medium text-text-secondary">{item.group}</h2>
                  )}
                  <button
                    type="button"
                    onClick={() => onOpen(item.id)}
                    className="flex w-full cursor-pointer items-start gap-3 rounded-xl border-0 bg-transparent px-1 py-4 text-left outline-none hover:bg-background-secondary-default focus-visible:ring-2 focus-visible:ring-border-focus-ring sm:px-3"
                  >
                    <NotificationVisual item={item} />
                    <span className="flex min-w-0 flex-1 flex-col gap-1">
                      <span className="flex items-center gap-2">
                        {item.unread && <span className="size-2 shrink-0 rounded-full bg-accent-500" role="img" aria-label="未读" />}
                        <span className={cx("min-w-0 truncate", item.unread ? "text-body-medium text-text-primary" : "text-body-regular text-text-secondary")}>
                          {item.title}
                        </span>
                        <Chip variant="caption" color="soft" className="hidden shrink-0 py-0.5 sm:inline-flex">{item.category}</Chip>
                        <span className="ml-auto shrink-0 text-caption-1-regular text-text-secondary">{item.timestamp}</span>
                      </span>
                      <span className="line-clamp-2 break-all text-body-2-regular text-text-secondary sm:line-clamp-1">{item.description}</span>
                      <span className="text-caption-1-regular text-text-secondary sm:hidden">{item.category}</span>
                    </span>
                  </button>
                </div>
              ))}
            </>
          )}
          {(!empty || !onFirstPage || failed) && children}
        </TabPanel>
      </Tabs>
    </section>,
  );
}
