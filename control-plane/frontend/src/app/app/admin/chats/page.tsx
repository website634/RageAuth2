"use client";

import { FormEvent, useCallback, useEffect, useState } from "react";
import { HiArrowPath, HiPlus } from "react-icons/hi2";
import { useApplication } from "@/app/app/providers/application-provider/context";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { adminApiFetch } from "@/lib/extra-api";
import { Card, CardSection } from "../components/card";
import { PlainAdminPage } from "../components/plain-admin-page";

type Channel = {
  id: string;
  name: string;
  topic: string | null;
  is_active: boolean;
  created_at: string;
};

type Message = {
  id: string;
  author_type: string;
  author_name: string;
  body: string;
  created_at: string;
};

const emptyChannel = {
  name: "",
  topic: "",
  is_active: true
};

export default function Page() {
  const application = useApplication();
  const [channels, setChannels] = useState<Channel[]>([]);
  const [messages, setMessages] = useState<Message[]>([]);
  const [selectedChannelId, setSelectedChannelId] = useState<string | null>(null);
  const [channelForm, setChannelForm] = useState(emptyChannel);
  const [messageBody, setMessageBody] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadChannels = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await adminApiFetch<Channel[]>(`/applications/${application.id}/chat_channels`);
      setChannels(data);
      setSelectedChannelId(current => current || data[0]?.id || null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load chat channels");
    } finally {
      setLoading(false);
    }
  }, [application.id]);

  const loadMessages = useCallback(async (channelId: string | null) => {
    if (!channelId) {
      setMessages([]);
      return;
    }
    const data = await adminApiFetch<Message[]>(`/applications/${application.id}/chat_channels/${channelId}/messages`);
    setMessages(data);
  }, [application.id]);

  useEffect(() => {
    loadChannels();
  }, [loadChannels]);

  useEffect(() => {
    loadMessages(selectedChannelId);
  }, [loadMessages, selectedChannelId]);

  async function createChannel(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    try {
      const created = await adminApiFetch<Channel>(`/applications/${application.id}/chat_channels`, {
        method: "POST",
        body: JSON.stringify({
          name: channelForm.name.trim(),
          topic: channelForm.topic.trim() || null,
          is_active: channelForm.is_active
        })
      });
      setChannelForm(emptyChannel);
      setSelectedChannelId(created.id);
      await loadChannels();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create channel");
    }
  }

  async function disableChannel(channel: Channel) {
    setError(null);
    await adminApiFetch<void>(`/applications/${application.id}/chat_channels/${channel.id}`, {
      method: "DELETE"
    });
    await loadChannels();
  }

  async function createMessage(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedChannelId || !messageBody.trim()) {
      return;
    }
    setError(null);
    await adminApiFetch<Message>(`/applications/${application.id}/chat_channels/${selectedChannelId}/messages`, {
      method: "POST",
      body: JSON.stringify({
        author_type: "admin",
        author_name: "Admin",
        body: messageBody.trim()
      })
    });
    setMessageBody("");
    await loadMessages(selectedChannelId);
  }

  return <PlainAdminPage title="Chats">
      <div className="mb-4 flex justify-end">
        <Button type="button" variant="secondary" onClick={loadChannels} disabled={loading}>
          <HiArrowPath className="mr-2 h-4 w-4" />
          Refresh
        </Button>
      </div>
      {error && <div className="mb-4 rounded-md border border-rose-300 bg-rose-50 px-3 py-2 text-sm text-rose-700 dark:border-rose-900 dark:bg-rose-950 dark:text-rose-200">{error}</div>}
      <div className="grid gap-6 xl:grid-cols-[24rem_1fr]">
        <div className="space-y-6">
          <Card>
            <CardSection>
              <form className="space-y-4" onSubmit={createChannel}>
                <div className="space-y-2">
                  <Label htmlFor="chat-name">Name</Label>
                  <Input id="chat-name" value={channelForm.name} onChange={event => setChannelForm(prev => ({
                    ...prev,
                    name: event.target.value
                  }))} required />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="chat-topic">Topic</Label>
                  <Textarea id="chat-topic" value={channelForm.topic} onChange={event => setChannelForm(prev => ({
                    ...prev,
                    topic: event.target.value
                  }))} />
                </div>
                <label className="flex items-center gap-2 text-sm">
                  <Checkbox checked={channelForm.is_active} onCheckedChange={checked => setChannelForm(prev => ({
                    ...prev,
                    is_active: checked === true
                  }))} />
                  Active
                </label>
                <Button type="submit" variant="primary" disabled={!channelForm.name.trim()}>
                  <HiPlus className="mr-2 h-4 w-4" />
                  Add channel
                </Button>
              </form>
            </CardSection>
          </Card>
          <Card>
            <CardSection>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Channel</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead className="w-28">Actions</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {channels.map(channel => <TableRow key={channel.id} className={selectedChannelId === channel.id ? "bg-primary-color/10" : undefined}>
                      <TableCell>
                        <button type="button" className="text-left font-medium text-primary-color" onClick={() => setSelectedChannelId(channel.id)}>
                          {channel.name}
                        </button>
                        {channel.topic && <div className="text-xs text-neutral-500 dark:text-neutral-400">{channel.topic}</div>}
                      </TableCell>
                      <TableCell>{channel.is_active ? "Active" : "Disabled"}</TableCell>
                      <TableCell>
                        <Button type="button" variant="secondary" onClick={() => disableChannel(channel)}>
                          Disable
                        </Button>
                      </TableCell>
                    </TableRow>)}
                  {channels.length === 0 && <TableRow>
                      <TableCell colSpan={3} className="text-center text-neutral-500">No chat channels yet</TableCell>
                    </TableRow>}
                </TableBody>
              </Table>
            </CardSection>
          </Card>
        </div>
        <Card>
          <CardSection className="space-y-4">
            <form className="space-y-3" onSubmit={createMessage}>
              <Label htmlFor="chat-message">Message</Label>
              <Textarea id="chat-message" value={messageBody} onChange={event => setMessageBody(event.target.value)} disabled={!selectedChannelId} />
              <Button type="submit" variant="primary" disabled={!selectedChannelId || !messageBody.trim()}>
                <HiPlus className="mr-2 h-4 w-4" />
                Send
              </Button>
            </form>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Author</TableHead>
                  <TableHead>Message</TableHead>
                  <TableHead>Created</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {messages.map(message => <TableRow key={message.id}>
                    <TableCell>
                      <div className="font-medium">{message.author_name}</div>
                      <div className="text-xs text-neutral-500 dark:text-neutral-400">{message.author_type}</div>
                    </TableCell>
                    <TableCell className="max-w-[32rem] whitespace-pre-wrap">{message.body}</TableCell>
                    <TableCell>{new Date(message.created_at).toLocaleString()}</TableCell>
                  </TableRow>)}
                {messages.length === 0 && <TableRow>
                    <TableCell colSpan={3} className="text-center text-neutral-500">No messages in this channel</TableCell>
                  </TableRow>}
              </TableBody>
            </Table>
          </CardSection>
        </Card>
      </div>
    </PlainAdminPage>;
}
