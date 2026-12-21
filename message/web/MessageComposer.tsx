import { useEffect, useRef, useState } from "react";
import { Input } from "@/components/base/input/input";
import { Textarea } from "@/components/base/textarea/textarea";
import { Radio, RadioGroup } from "@/components/base/radio/radio";
import { Select, SelectItem } from "@/components/base/select/select";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Button } from "@/components/base/buttons/button";
import { Modal, ModalBody, ModalFooter, ModalHeader } from "@/components/base/modal/modal";
import { broadcastScope, useMessageClient, useMessages, type MessageTemplate } from "./client";

const placeholder = /\{\{([a-z][a-z0-9_]{0,39})\}\}/g;
const dates = { publish_at: "发布时间", visible_from: "开始可见", visible_until: "结束可见" } as const;
const iso = (value: string) => (value ? new Date(value).toISOString() : undefined);

export function MessageComposer({ uin }: { uin: string }) {
  const page = useMessages(uin, "templates");
  const [receipt, setReceipt] = useState("");
  const receiptRef = useRef<HTMLParagraphElement>(null);
  useEffect(() => {
    if (receipt) receiptRef.current?.scrollIntoView({ block: "center" });
  }, [receipt]);
  const templates = page.data?.templates;
  return (
    <>
      {receipt && (
        <p
          ref={receiptRef}
          role="status"
          className="rounded-lg bg-notification-success-background p-3 text-body-medium text-notification-success-foreground"
        >
          {receipt}
        </p>
      )}
      {page.isPending ? (
        <p role="status">正在加载…</p>
      ) : !templates?.length ? (
        <p role="alert">
          暂无可用模板。
          <Button variant="ghost" onClick={() => void page.refetch()}>
            重试
          </Button>
        </p>
      ) : (
        <Composer key={receipt} templates={templates} uin={uin} onSuccess={setReceipt} />
      )}
    </>
  );
}

function Composer({
  templates,
  uin,
  onSuccess,
}: {
  templates: MessageTemplate[];
  uin: string;
  onSuccess: (value: string) => void;
}) {
  const { clientKey, displayDate, messageKey, labels, publish: submit, isInvalid } = useMessageClient();
  const [id, setID] = useState(templates[0].id);
  const [all, setAll] = useState(templates[0].default_audience === "all");
  const [scope, setScope] = useState(templates[0].default_audience_scope);
  const [expiry, setExpiry] = useState<"template" | "permanent" | "until">("template");
  const [targets, setTargets] = useState("");
  const [variables, setVariables] = useState<Record<string, string>>({});
  const [times, setTimes] = useState({ publish_at: "", visible_from: "", visible_until: "" });
  const [confirm, setConfirm] = useState(false);
  const [key, setKey] = useState(clientKey);
  const cache = useQueryClient();
  const template = templates.find((row) => row.id === id);
  const ttl = template?.default_ttl_hours ?? 0;
  const templateExpiry = ttl ? `可见后 ${ttl} 小时` : "长期有效";
  const expiryLabel =
    expiry === "template"
      ? templateExpiry
      : expiry === "permanent"
        ? "长期有效"
        : `至 ${displayDate(times.visible_until)}`;
  const recipients = all ? [] : targets.split(/[\s,，]+/).filter(Boolean);
  const render = (text: string) =>
    text.replace(placeholder, (token, name: string) => variables[name] || token);
  const fields = [
    ...new Set(
      [
        ...(template ? template.title_template + "\n" + template.body_template : "").matchAll(placeholder),
      ].map((match) => match[1]),
    ),
  ];
  const title = render(template?.title_template ?? "");
  const body = render(template?.body_template ?? "");
  const publish = useMutation({
    mutationFn: () =>
      submit({
        operation_key: key,
        template_id: id,
        variables,
        audience: all ? "all" : "selected",
        recipients,
        audience_scope: all ? scope : undefined,
        permanent: expiry === "permanent",
        publish_at: iso(times.publish_at),
        visible_from: iso(times.visible_from),
        visible_until: expiry === "until" ? iso(times.visible_until) : undefined,
      }),
    onSuccess: (result) => {
      onSuccess(
        all
          ? `全体消息 #${result.id} 已提交，${broadcastScope[scope]}。`
          : `消息 #${result.id} 已提交，共 ${result.recipient_count} 位收件人。`,
      );
      void cache.invalidateQueries({ queryKey: messageKey(uin) });
    },
  });
  const changed = () => {
    if (publish.isError) {
      setKey(clientKey());
      publish.reset();
    }
  };
  const publishTime = times.publish_at ? Date.parse(times.publish_at) : Date.now();
  const start = times.visible_from ? Date.parse(times.visible_from) : publishTime;
  const error = !template
    ? "请重新选择模板。"
    : !all &&
        (!recipients.length ||
          recipients.some((value) => !/^[1-9]\d{0,18}$/.test(value)) ||
          new Set(recipients).size !== recipients.length)
      ? "请填写有效且不重复的平台 UIN。"
      : fields.some((name) => !variables[name]?.trim())
        ? "请填写所有模板字段。"
        : [...title].length > 120 || [...body].length > 2000
          ? "标题最多 120 字，正文最多 2000 字。"
          : expiry === "until" && !times.visible_until
            ? "请填写结束可见时间。"
            : start < publishTime ||
                (expiry === "until" && Date.parse(times.visible_until) <= Math.max(start, Date.now()))
              ? "开始可见时间不能早于发布，结束时间须晚于开始时间和当前时间。"
              : "";
  return (
    <>
      <div className="grid min-w-0 gap-5">
        <div className="grid items-start gap-5 sm:grid-cols-2">
          <Select
            label="消息模板"
            selectedKey={id}
            onSelectionChange={(value) => {
              const next = templates.find((item) => item.id === value);
              if (!next || next.id === id) return;
              changed();
              setID(next.id);
              setVariables({});
              setAll(next.default_audience === "all");
              setScope(next.default_audience_scope);
              setExpiry("template");
              setTimes({ ...times, visible_until: "" });
            }}
          >
            {templates.map((item) => (
              <SelectItem key={item.id} id={item.id} textValue={`${item.message_type} · ${item.name}`}>
                {item.message_type} · {item.name}
              </SelectItem>
            ))}
          </Select>
          <div className="grid gap-2">
            <span className="text-body-medium text-text-primary">接收范围</span>
            <RadioGroup
              orientation="horizontal"
              className="min-h-10 flex-row flex-wrap gap-x-5"
              aria-label="接收范围"
              value={all ? "all" : "selected"}
              onChange={(value) => {
                changed();
                setAll(value === "all");
              }}
            >
              <Radio value="selected">指定用户</Radio>
              <Radio value="all">全体用户</Radio>
            </RadioGroup>
          </div>
        </div>
        {all ? (
          <div className="grid gap-2 rounded-xl bg-background-secondary-default p-3">
            <span className="text-body-medium text-text-primary">全体消息的用户范围</span>
            <RadioGroup
              aria-label="全体消息的用户范围"
              orientation="horizontal"
              className="flex-row flex-wrap gap-x-5"
              value={scope}
              onChange={(value) => {
                changed();
                setScope(value === "future" ? "future" : "existing");
              }}
            >
              <Radio value="existing">{broadcastScope.existing}</Radio>
              <Radio value="future">{broadcastScope.future}</Radio>
            </RadioGroup>
          </div>
        ) : (
          <Textarea
            label="接收人 UIN"
            rows={3}
            placeholder="填写平台 UIN，多个用空格、换行或逗号分隔"
            value={targets}
            onChange={(value) => {
              changed();
              setTargets(value);
            }}
          />
        )}
        {fields.map((name) => (
          <Textarea
            key={name}
            label={labels[name] ?? name}
            autoResize
            rows={name === "content" ? 4 : 1}
            maxRows={10}
            maxLength={name === "title" ? 120 : 2000}
            showCount={name === "content" || name === "title"}
            value={variables[name] ?? ""}
            onChange={(value) => {
              changed();
              setVariables({ ...variables, [name]: value });
            }}
          />
        ))}
        <div className="grid gap-2">
          <span className="text-body-medium text-text-primary">有效期</span>
          <RadioGroup
            aria-label="有效期"
            orientation="horizontal"
            className="flex-row flex-wrap gap-x-5"
            value={expiry}
            onChange={(value) => {
              changed();
              setExpiry(value as typeof expiry);
            }}
          >
            <Radio value="template">模板默认（{templateExpiry}）</Radio>
            {ttl > 0 && <Radio value="permanent">长期有效</Radio>}
            <Radio value="until">指定截止时间</Radio>
          </RadioGroup>
        </div>
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {(Object.keys(dates) as (keyof typeof dates)[]).map(
            (name) =>
              (name !== "visible_until" || expiry === "until") && (
                <Input
                  key={name}
                  label={dates[name]}
                  type="datetime-local"
                  value={times[name]}
                  hint={
                    name === "publish_at"
                      ? "留空立即发布"
                      : name === "visible_from"
                        ? "留空随发布开始展示"
                        : "到期后不再展示"
                  }
                  onChange={(value) => {
                    changed();
                    setTimes({ ...times, [name]: value });
                  }}
                />
              ),
          )}
        </div>
      </div>
      <div className="mt-5 flex flex-wrap items-center justify-end gap-3">
        {error && <span className="text-caption-1-regular text-text-secondary">{error}</span>}
        <Button variant="primary" disabled={!!error} onClick={() => setConfirm(true)}>
          预览并发布
        </Button>
      </div>
      <Modal
        isOpen={confirm}
        onOpenChange={(open) => {
          if (!publish.isPending) setConfirm(open);
        }}
      >
        <ModalHeader
          closeLabel="返回修改"
          title={all ? "确认向全体用户群发？" : `确认发送给 ${recipients.length} 位用户？`}
        />
        <ModalBody>
          <div className="grid gap-3 break-all">
            <p className="text-caption-1-regular text-text-secondary max-h-40 overflow-auto">
              {all ? broadcastScope[scope] : `接收人 UIN · ${recipients.join("、")}`}
            </p>
            <strong>{title}</strong>
            <p className="whitespace-pre-wrap">{body}</p>
            <p className="text-caption-1-regular text-text-secondary">
              {times.publish_at ? displayDate(times.publish_at) + " 发布" : "立即发布"} ·{" "}
              {times.visible_from ? displayDate(times.visible_from) : "发布"}起可见，{expiryLabel}
            </p>
            {publish.isError && (
              <p role="alert">
                {isInvalid(publish.error)
                  ? "未能发布，请检查接收人 UIN、时间及模板内容。"
                  : "暂时无法确认发布结果。请保持内容不变重试，或核对发布记录。"}
              </p>
            )}
          </div>
        </ModalBody>
        <ModalFooter>
          <Button variant="secondary" disabled={publish.isPending} onClick={() => setConfirm(false)}>
            返回修改
          </Button>
          <Button variant="primary" disabled={publish.isPending} onClick={() => publish.mutate()}>
            {publish.isPending ? "提交中…" : all ? "确认群发" : "确认发布"}
          </Button>
        </ModalFooter>
      </Modal>
    </>
  );
}
