"use client";

import { useTemplateCopy } from "@/components/foundations/template-copy/template-copy";

import type { ComponentType, HTMLAttributes, Ref } from "react";

import {
  RiCheckboxCircleFill,
  RiErrorWarningFill,
  RiInformationFill,
  RiRefreshLine,
  RiNotification3Fill,
  RiNotificationOffLine,
} from "@remixicon/react";
import { Avatar, type AvatarProps } from "@/components/base/avatar/avatar";
import { Button } from "@/components/base/buttons/button";
import {
  SegmentedControl,
  SegmentedControlItem,
} from "@/components/base/segmented-control/segmented-control";
import { cx, sortCx } from "@/utils/cx";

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
  ref?: Ref<HTMLDivElement>;
}

const STATUS_ICON: Record<NotificationCenterStatus, IconComponent> = {
  neutral: RiNotification3Fill,
  information: RiInformationFill,
  success: RiCheckboxCircleFill,
  error: RiErrorWarningFill,
};

const styles = sortCx({
  status: {
    neutral: "bg-background-tertiary-default text-text-secondary",
    information: "bg-notification-information-background text-notification-information-foreground",
    success: "bg-notification-success-background text-notification-success-foreground",
    error: "bg-notification-error-background text-notification-error-foreground",
  },
});

const TABS: { id: NotificationCenterTab; label: string }[] = [
  { id: "all", label: "全部" },
  { id: "unread", label: "未读" },
  { id: "broadcast", label: "群发" },
  { id: "selected", label: "定向" },
];

function NotificationVisual({ item }: { item: NotificationCenterItem }) {
  const localize = useTemplateCopy();
  if (item.avatar) {
    return localize(<Avatar {...item.avatar} size="lg" className="size-10" />);
  }

  const status = item.status ?? "neutral";
  const Icon = item.icon ?? STATUS_ICON[status];

  return localize(
    <span
      className={cx("flex size-10 shrink-0 items-center justify-center rounded-full", styles.status[status])}
    >
      <Icon className="size-5" aria-hidden />
    </span>,
  );
}

// The inbox API owns filtering and read receipts across cursor pages.
export function NotificationCenter({
  notifications,
  tab,
  onTabChange,
  onOpen,
  onRefresh,
  refreshing,
  unreadCount,
  title = "消息中心",
  emptyMessage = "暂无消息",
  className,
  ref,
  children,
  ...props
}: NotificationCenterProps) {
  const localize = useTemplateCopy();
  return localize(
    <section
      ref={ref}
      aria-label={title}
      className={cx(
        "flex w-full max-w-3xl flex-col overflow-hidden rounded-3xl border border-solid border-border-button-default bg-background-primary-default",
        className,
      )}
      {...props}
    >
      <div className="flex flex-col gap-3 p-4 pb-2 sm:p-5 sm:pb-3">
        <div className="flex items-center justify-between gap-4">
          <div className="flex min-w-0 flex-col gap-0.5">
            <h1 className="text-title-3-medium text-text-primary">{title}</h1>
            <p className="text-body-regular text-text-secondary">
              {unreadCount == null
                ? "站内通知"
                : unreadCount === 0
                  ? "暂无未读消息"
                  : `${unreadCount} 条未读消息`}
            </p>
          </div>
          <Button
            variant="ghost"
            size="small"
            leadingIcon={RiRefreshLine}
            onClick={onRefresh}
            disabled={refreshing}
          >
            刷新
          </Button>
        </div>

        <SegmentedControl
          aria-label="消息筛选"
          selectedKeys={[tab]}
          onSelectionChange={(keys) => {
            const next = [...(keys as Set<string>)][0] as NotificationCenterTab | undefined;
            if (next) onTabChange(next);
          }}
          className="flex w-full"
        >
          {TABS.map(({ id, label }) => (
            <SegmentedControlItem key={id} id={id} className="flex-1">
              {label}
            </SegmentedControlItem>
          ))}
        </SegmentedControl>
      </div>

      <div className="bg-background-secondary-default p-2 sm:p-3">
        {notifications.length === 0 ? (
          <div className="flex min-h-64 flex-col items-center justify-center gap-2 rounded-2xl bg-background-primary-default px-6 text-center">
            <span className="flex size-11 items-center justify-center rounded-full bg-background-secondary-default text-foreground-icon-secondary">
              <RiNotificationOffLine className="size-5" aria-hidden />
            </span>
            <p className="text-body-medium text-text-primary">{emptyMessage}</p>
          </div>
        ) : (
          <div className="flex flex-col gap-2">
            {notifications.map((item, index) => {
              const unread = item.unread;
              return (
                <div key={item.id}>
                  {notifications[index - 1]?.group !== item.group && (
                    <h2 className="px-2 py-2 text-caption-1-medium text-text-secondary">{item.group}</h2>
                  )}
                  <button
                    type="button"
                    onClick={() => onOpen(item.id)}
                    className="flex w-full cursor-pointer gap-3 rounded-xl border-0 bg-background-primary-default p-3 text-left outline-none hover:bg-background-tertiary-default focus-visible:ring-2 focus-visible:ring-border-focus-ring sm:p-4"
                  >
                    <NotificationVisual item={item} />
                    <span className="flex min-w-0 flex-1 flex-col gap-1">
                      <span className="flex min-w-0 items-start justify-between gap-3">
                        <span className="text-caption-1-medium text-text-secondary">{item.category}</span>
                        <span className="flex shrink-0 items-center gap-2">
                          <span className="text-caption-1-medium whitespace-nowrap text-text-tertiary">
                            {item.timestamp}
                          </span>
                          {unread ? (
                            <span
                              className="size-2 rounded-full bg-accent-500"
                              role="img"
                              aria-label="未读"
                            />
                          ) : null}
                        </span>
                      </span>
                      <span
                        className={cx(
                          "line-clamp-2 break-all text-body-medium",
                          unread ? "text-text-primary" : "text-text-secondary",
                        )}
                      >
                        {item.title}
                      </span>
                      <span className="line-clamp-2 break-all text-body-2-regular text-text-secondary">
                        {item.description}
                      </span>
                    </span>
                  </button>
                </div>
              );
            })}
          </div>
        )}
      </div>
      {children}
    </section>,
  );
}
