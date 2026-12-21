import { useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { RiArrowRightLine, RiNotification3Line } from "@remixicon/react";
import { Button } from "@/components/base/buttons/button";
import { Modal, ModalBody, ModalFooter, ModalHeader } from "@/components/base/modal/modal";
import { Popover, PopoverHeader, PopoverTrigger } from "@/components/base/popover/popover";
import { useMessageClient, useMessages, type MessageItem } from "./client";

// The opened message remains visible when the unread query drops its row.
export function useMessageDetail(uin: string) {
  const [opened, setOpened] = useState<MessageItem>();
  const { displayDate, messageKey, read: markRead, action } = useMessageClient();
  const cache = useQueryClient();
  const read = useMutation({
    mutationFn: markRead,
    onSuccess: () => cache.invalidateQueries({ queryKey: messageKey(uin) }),
  });
  const openMessage = (item: MessageItem) => {
    setOpened(item);
    if (!item.read_at) read.mutate(item.id);
  };
  const link = opened && action?.(opened);
  const detail = opened && (
    <Modal
      isOpen
      onOpenChange={(open) => {
        if (!open) setOpened(undefined);
      }}
    >
      <ModalHeader title={opened.message_type} closeLabel="关闭详情" />
      <ModalBody>
        <div className="grid gap-3 break-all">
          <h2 className="text-title-3-medium text-text-primary">{opened.title}</h2>
          <p className="whitespace-pre-wrap text-body-regular text-text-primary">{opened.body}</p>
          <div className="grid gap-1 text-caption-1-regular text-text-secondary">
            <span>
              发布人 UIN {opened.publisher_uin} · {displayDate(opened.publish_at)} 发布
            </span>
            <span>
              {displayDate(opened.visible_from)} 起可见
              {opened.visible_until ? `，至 ${displayDate(opened.visible_until)}` : "，长期有效"}
            </span>
          </div>
          {read.isError && read.variables === opened.id && (
            <p role="alert">
              未能标记已读。
              <Button size="small" variant="ghost" onClick={() => read.mutate(opened.id)}>
                重试
              </Button>
            </p>
          )}
        </div>
      </ModalBody>
      <ModalFooter>
        <Button variant="secondary" onClick={() => setOpened(undefined)}>
          关闭
        </Button>
        {link && (
          <Button
            onClick={() => {
              setOpened(undefined);
              link.open();
            }}
          >
            {link.label}
          </Button>
        )}
      </ModalFooter>
    </Modal>
  );
  return { openMessage, detail };
}

export function MessagePreview({ uin, unread, desktop }: { uin: string; unread?: number; desktop: boolean }) {
  const { viewAll, displayDate } = useMessageClient();
  const [open, setOpen] = useState(false);
  const { openMessage, detail } = useMessageDetail(uin);
  const page = useMessages(open ? uin : "", "inbox", { filter: "unread" });
  const items = page.data?.items?.slice(0, 3) ?? [];
  return (
    <>
      <span className="relative inline-flex shrink-0">
        <PopoverTrigger isOpen={open} onOpenChange={setOpen}>
          <Button
            variant="ghost"
            iconOnly
            leadingIcon={RiNotification3Line}
            title="消息"
            aria-label={unread ? `消息，${unread} 条未读` : "消息"}
          />
          <Popover
            placement={desktop ? "top start" : "bottom end"}
            className="w-76 border-solid"
            dialogClassName="gap-1 p-1"
            containerPadding={12}
          >
            <PopoverHeader className="px-2 py-1" title={unread ? `未读消息（${unread}）` : "未读消息"} />
            {page.isError ? (
              <Button variant="ghost" size="small" onClick={() => void page.refetch()}>
                重新加载
              </Button>
            ) : (
              !items.length && (
                <p className="p-3 text-center text-body-regular text-text-secondary">
                  {page.isPending ? "正在加载…" : "没有未读消息"}
                </p>
              )
            )}
            {items.map((item) => (
              <button
                type="button"
                key={item.id}
                className="flex w-full cursor-pointer items-start gap-2 rounded-lg border-0 bg-transparent p-2 text-left outline-none hover:bg-background-secondary-default focus-visible:ring-2 focus-visible:ring-border-focus-ring"
                onClick={() => {
                  setOpen(false);
                  openMessage(item);
                }}
              >
                <span className="mt-1.5 size-2 shrink-0 rounded-full bg-accent-500" aria-hidden />
                <span className="grid min-w-0 flex-1 gap-0.5">
                  <span className="truncate text-body-medium text-text-primary">{item.title}</span>
                  <span className="text-caption-1-regular text-text-secondary">
                    {item.message_type} · {displayDate(item.visible_from)}
                  </span>
                </span>
              </button>
            ))}
            <Button
              variant="secondary"
              size="small"
              trailingIcon={RiArrowRightLine}
              onClick={() => {
                setOpen(false);
                viewAll();
              }}
            >
              查看全部消息
            </Button>
          </Popover>
        </PopoverTrigger>
        {!!unread && (
          <span
            aria-hidden
            className="pointer-events-none absolute right-1 top-1 size-2 rounded-full bg-accent-500"
          />
        )}
      </span>
      {detail}
    </>
  );
}
