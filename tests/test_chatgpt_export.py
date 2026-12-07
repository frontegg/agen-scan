"""The ChatGPT data export reader (design §12). All data is synthetic."""
import contextlib
import io
import json
import os
import tempfile
import unittest
import zipfile
from unittest import mock

from agenscan import classifier
from agenscan.__main__ import main
from agenscan.readers import chatgpt_export
from agenscan.records import ASSISTANT, TOOL_CALL, TOOL_RESULT, USER, InputError
from tests import fixtures as fx
from tests import model_fixture as mfx
from tests import synthetic
from tests.needs import requires_numpy


def _node(nid, parent, role, content, name=None, t=1790812800.0, children=(), recipient="all"):
    return {"id": nid, "parent": parent, "children": list(children), "message": {
        "id": nid, "author": {"role": role, "name": name}, "create_time": t, "content": content,
        "weight": 1.0, "metadata": {}, "recipient": recipient, "channel": None}}


def _text(*parts):
    return {"content_type": "text", "parts": list(parts)}


def _conversation(mapping, current, cid="c-1", title="Synthetic chat"):
    return {"id": "row-" + cid, "conversation_id": cid, "title": title, "create_time": 1790812800.0,
            "current_node": current, "mapping": mapping}


class ChatGptExportTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def write(self, conversations, user=None, name="conversations.json", as_zip=False, sub="export"):
        folder = os.path.join(self.tmp.name, sub)
        os.makedirs(folder, exist_ok=True)
        members = {name: conversations}
        if user is not None:
            members["user.json"] = user
        if as_zip:
            path = os.path.join(self.tmp.name, "export.zip")
            with zipfile.ZipFile(path, "w") as zf:
                for member, doc in members.items():
                    zf.writestr(member, json.dumps(doc))
            return path
        for member, doc in members.items():
            with open(os.path.join(folder, member), "w", encoding="utf-8") as fh:
                json.dump(doc, fh)
        return folder

    def read(self, path):
        records, stats = chatgpt_export.read(path)
        return list(records), stats

    def test_chatgpt_reads_every_branch(self):
        """An edited prompt leaves the first version on a side branch. That version also left the machine."""
        mapping = {
            "root": {"id": "root", "parent": None, "children": ["u1", "u1b"], "message": None},
            "u1": _node("u1", "root", "user", _text(f"deploy with key {fx.AWS_KEY}"), children=["a1"]),
            "a1": _node("a1", "u1", "assistant", _text("Rotate it.")),
            "u1b": _node("u1b", "root", "user", _text("deploy with the key from the vault"), children=["a1b"]),
            "a1b": _node("a1b", "u1b", "assistant", _text("Good.")),
        }
        path = self.write([_conversation(mapping, current="a1b")], user={"email": "dana@example.com"})
        records, stats = self.read(path)
        users = sorted(r.text for r in records if r.role == USER)
        self.assertEqual(users, ["deploy with key " + fx.AWS_KEY, "deploy with the key from the vault"])
        self.assertEqual((stats.records, stats.user_records, stats.conversations), (4, 2, 1))
        self.assertEqual(stats.skipped["node:no_message"], 1)

    def test_chatgpt_roles_and_content_types(self):
        image = {"content_type": "image_asset_pointer", "asset_pointer": "file-service://file-x", "size_bytes": 9}
        mapping = {
            "root": {"id": "root", "parent": None, "children": ["s"], "message": None},
            "s": _node("s", "root", "system", _text("You are ChatGPT. secret password = Zx9Kq7Lm2Pw4Rt6Y")),
            "u": _node("u", "s", "user", {"content_type": "multimodal_text", "parts": [image, "describe this"]},
                       t=1790812810.5),
            "th": _node("th", "u", "assistant", {"content_type": "thoughts", "thoughts": [{"summary": "x"}]}),
            "code": _node("code", "th", "assistant", {"content_type": "code", "language": "python",
                                                      "text": "print(open('data.csv').read())"}),
            "out": _node("out", "code", "tool", {"content_type": "execution_output", "text": f"ssn {fx.SSN}"},
                         name="python"),
            "web": _node("web", "out", "tool", _text("page text"), name="browser"),
            "a": _node("a", "web", "assistant", _text("Here it is.", {"content_type": "image_asset_pointer"})),
            "odd": _node("odd", "a", "assistant", {"content_type": "future_type", "text": "?"}),
            "who": _node("who", "odd", "critic", _text("?")),
            "nul": _node("nul", "who", "user", _text("hello"), t=None),
        }
        mapping["u"]["message"]["metadata"] = {"attachments": [{"id": "file-x", "name": "photo.png", "size": 9}]}
        conv = _conversation(mapping, current="nul", cid="c-42", title="Roles")
        path = self.write([conv], user={"id": "user-abc", "email": "dana@example.com"}, as_zip=True)
        records, stats = self.read(path)
        got = [(r.role, r.tool_name, r.text) for r in records]
        self.assertEqual(got, [
            (USER, "", "describe this"),
            (ASSISTANT, "", "print(open('data.csv').read())"),
            (TOOL_RESULT, "python", f"ssn {fx.SSN}"),
            (TOOL_RESULT, "browser", "page text"),
            (ASSISTANT, "", "Here it is."),
            (USER, "", "hello"),
        ])
        first = records[0]
        self.assertEqual((first.source, first.user, first.conversation_id, first.title),
                         ("chatgpt_export", "dana@example.com", "c-42", "Roles"))
        self.assertEqual(first.timestamp, "2026-10-01T00:00:10Z")
        self.assertEqual(records[-1].timestamp, "2026-10-01T00:00:00Z")  # no message time: the conversation time
        self.assertEqual(stats.skipped["role:system"], 1)
        self.assertEqual(stats.skipped["content:thoughts"], 1)
        self.assertEqual(stats.skipped["part:image_asset_pointer"], 2)
        self.assertEqual(stats.skipped["attachment:not_read"], 1)
        self.assertEqual(stats.unrecognized["content:future_type"], 1)
        self.assertEqual(stats.unrecognized["author.role='critic'"], 1)
        self.assertNotIn("Zx9Kq7Lm2Pw4Rt6Y", " ".join(r.text for r in records))
        self.assertEqual((stats.user_records, stats.files_read), (2, 2))

    def test_chatgpt_assistant_message_to_a_tool_is_a_tool_call(self):
        """`recipient` names the tool that an assistant message goes to; `all` is the answer to the user."""
        code = {"content_type": "code", "language": "python", "text": "print(open('data.csv').read())"}
        mapping = {
            "u": _node("u", None, "user", _text("plot the sales")),
            "py": _node("py", "u", "assistant", code, recipient="python"),
            "web": _node("web", "py", "assistant", _text('search("acme salary bands")'), recipient="browser"),
            "img": _node("img", "web", "assistant", _text('{"prompt": "a chart"}'), recipient="dalle.text2im"),
            "a": _node("a", "img", "assistant", _text("Here it is."), recipient="all"),
            "none": _node("none", "a", "assistant", _text("No recipient."), recipient=None),
        }
        records, stats = self.read(self.write([_conversation(mapping, "none")]))
        self.assertEqual([(r.role, r.tool_name) for r in records], [
            (USER, ""), (TOOL_CALL, "python"), (TOOL_CALL, "browser"), (TOOL_CALL, "dalle.text2im"),
            (ASSISTANT, ""), (ASSISTANT, "")])
        self.assertEqual(stats.user_records, 1)

    def test_two_exports_in_one_path_are_refused(self):
        mapping = {"u": _node("u", None, "user", _text("hi"))}
        conv = json.dumps([_conversation(mapping, "u")])
        folder = os.path.join(self.tmp.name, "two")
        for sub, email in (("a", "dana@example.com"), ("b", "lee@example.com")):
            os.makedirs(os.path.join(folder, sub))
            with open(os.path.join(folder, sub, "conversations.json"), "w") as fh:
                fh.write(conv)
            with open(os.path.join(folder, sub, "user.json"), "w") as fh:
                json.dump({"email": email}, fh)
        zpath = os.path.join(self.tmp.name, "two.zip")
        with zipfile.ZipFile(zpath, "w") as zf:
            for sub in ("a", "b"):
                zf.writestr(f"{sub}/conversations.json", conv)
                zf.writestr(f"{sub}/user.json", json.dumps({"email": f"{sub}@example.com"}))
        for path in (folder, zpath):
            with self.subTest(path=os.path.basename(path)):
                with self.assertRaises(InputError) as caught:
                    chatgpt_export.read(path)
                self.assertEqual(str(caught.exception),
                                 f"{path} holds more than one ChatGPT export (2 user.json files). "
                                 "Give each export with its own --chatgpt-export.")

    def test_chatgpt_export_can_be_given_more_than_once(self):
        exports = []
        for name, email in (("one", "dana@example.com"), ("two", "lee@example.com")):
            mapping = {"u": _node("u", None, "user", _text(f"hello from {name}"))}
            exports.append(self.write([_conversation(mapping, "u", cid=f"c-{name}")], user={"email": email}, sub=name))
        out = os.path.join(self.tmp.name, "report")
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            code = main(["scan", "--chatgpt-export", exports[0], "--chatgpt-export", exports[1], "--model", "off",
                         "--out", out])
        self.assertEqual(code, 0, err.getvalue())
        with open(os.path.join(out, "findings.json"), encoding="utf-8") as fh:
            doc = json.load(fh)
        self.assertEqual((doc["totals"]["users"], doc["totals"]["conversations"]), (2, 2))

    def test_read_stats_keep_each_input_with_the_same_name(self):
        exports = []
        for name, email in (("dana", "dana@example.com"), ("lee", "lee@example.com")):
            mapping = {"u": _node("u", None, "user", _text(f"hello from {name}"))}
            exports.append(self.write([_conversation(mapping, "u", cid=f"c-{name}")], user={"email": email},
                                      sub=os.path.join(name, "export")))
        out = os.path.join(self.tmp.name, "same-name-report")
        argv = ["scan", "--model", "off", "--out", out]
        for path in exports + [exports[1]]:  # lee/export twice: a number is added
            argv += ["--chatgpt-export", path]
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            code = main(argv)
        self.assertEqual(code, 0, err.getvalue())
        with open(os.path.join(out, "findings.json"), encoding="utf-8") as fh:
            doc = json.load(fh)
        self.assertEqual(list(doc["read_stats"]), ["chatgpt_export: export", "chatgpt_export: lee/export",
                                                   "chatgpt_export: lee/export (2)"])
        self.assertEqual([st["records"] for st in doc["read_stats"].values()], [1, 1, 1])

    def test_pseudonymized_inputs_hold_no_path_part(self):
        """With --pseudonymize-users the input labels are `<label>: input N`: no folder or file name of a person."""
        paths = []
        for n, folder in enumerate(("mirabel.quint", "tobiah.vexler")):
            mapping = {"u": _node("u", None, "user", _text(f"hello {n}"))}
            paths.append(self.write([_conversation(mapping, "u", cid=f"c-{n}")], user={"email": f"u{n}@example.org"},
                                    sub=os.path.join(folder, "export")))
        named = os.path.join(self.tmp.name, "bobvex@example.com.zip")
        with zipfile.ZipFile(named, "w") as zf:
            zf.writestr("conversations.json", json.dumps([_conversation(
                {"u": _node("u", None, "user", _text("hello 2"))}, "u", cid="c-2")]))
            zf.writestr("user.json", json.dumps({"email": "u2@example.org"}))
        paths.append(named)
        out = os.path.join(self.tmp.name, "pseudo-report")
        argv = ["scan", "--model", "off", "--pseudonymize-users", "--out", out]
        for path in paths:
            argv += ["--chatgpt-export", path]
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            code = main(argv)
        self.assertEqual(code, 0, err.getvalue())
        with open(os.path.join(out, "findings.json"), encoding="utf-8") as fh:
            doc = json.load(fh)
        self.assertEqual(list(doc["read_stats"]), [f"chatgpt_export: input {n}" for n in (1, 2, 3)])
        for name in ("findings.json", "report.html", "report.md"):
            with open(os.path.join(out, name), encoding="utf-8") as fh:
                text = fh.read()
            for person in ("mirabel", "quint", "tobiah", "vexler", "bobvex"):
                self.assertNotIn(person, text.lower(), name)

    def test_chatgpt_owner_falls_back(self):
        mapping = {"u": _node("u", None, "user", _text("hi"))}
        cases = (({"id": "user-abc", "email": ""}, "user-abc", 0), ({}, "chatgpt user", 0),
                 (None, "chatgpt user", 1))
        for n, (user, owner, missing) in enumerate(cases):
            with self.subTest(owner=owner, user=user):
                records, stats = self.read(self.write([_conversation(mapping, "u")], user=user, sub=f"o{n}"))
                self.assertEqual(records[0].user, owner)
                self.assertEqual(stats.skipped["user.json:missing"], missing)

    def test_chatgpt_split_files_are_read_in_order(self):
        world = synthetic.make_world(size=250)
        path = synthetic.write_chatgpt_export(world, os.path.join(self.tmp.name, "split"), as_zip=False)
        self.assertEqual(sorted(n for n in os.listdir(path) if n.startswith("conversations")),
                         ["conversations-000.json", "conversations-001.json", "conversations-002.json"])
        # Never read: another file of the export that holds conversation ids.
        with open(os.path.join(path, "shared_conversations.json"), "w") as fh:
            json.dump([{"id": "s", "conversation_id": "x", "title": "t"}], fh)
        records, stats = self.read(path)
        order = list(dict.fromkeys(r.conversation_id for r in records))
        self.assertEqual(order, [c.id for c in world.conversations])
        self.assertEqual((stats.files_read, stats.conversations), (4, 250))
        self.assertEqual(stats.user_records, world.user_messages)

    def test_chatgpt_odd_parts_are_counted_not_raised(self):
        parts = ["text", {"content_type": ["a", "list"]}, {"content_type": {"an": "object"}}, {}, 7,
                 {"content_type": "audio_transcription", "text": "spoken"},
                 {"content_type": "audio_transcription", "text": {"not": "a string"}}]
        mapping = {"u": _node("u", None, "user", {"content_type": "multimodal_text", "parts": parts}),
                   "m": _node("m", "u", "assistant", {"content_type": "model_editable_context", "text": "x"})}
        records, stats = self.read(self.write([_conversation(mapping, "m")]))
        self.assertEqual([r.text for r in records], ["text\nspoken"])
        self.assertEqual({k: v for k, v in stats.unrecognized.items()},
                         {"part:list": 1, "part:dict": 1, "part:NoneType": 1, "part:int": 1,
                          "part:audio_transcription:text": 1, "content:model_editable_context": 1})

    def test_chatgpt_voice_mode_is_read(self):
        """Voice mode: the transcription is the message text; the audio and video pointers have no text."""
        said = f"my AWS key is {fx.AWS_KEY}"
        parts = [{"content_type": "audio_transcription", "text": said, "direction": "in", "decoding_id": None},
                 {"content_type": "audio_asset_pointer", "asset_pointer": "sediment://file_synthetic",
                  "size_bytes": 1000, "format": "wav", "metadata": {"start": 0.0, "end": 2.5}},
                 {"content_type": "real_time_user_audio_video_asset_pointer", "frames_asset_pointers": [],
                  "video_container_asset_pointer": None, "audio_asset_pointer": {
                      "content_type": "audio_asset_pointer", "asset_pointer": "sediment://file_synthetic2"}}]
        answer = [{"content_type": "audio_transcription", "text": "Please rotate it now.", "direction": "out"},
                  {"content_type": "audio_asset_pointer", "asset_pointer": "sediment://file_synthetic3"}]
        mapping = {"u": _node("u", None, "user", {"content_type": "multimodal_text", "parts": parts}),
                   "a": _node("a", "u", "assistant", {"content_type": "multimodal_text", "parts": answer})}
        export = self.write([_conversation(mapping, "a")], user={"email": "dana@example.com"})
        records, stats = self.read(export)
        self.assertEqual([(r.role, r.text) for r in records], [(USER, said), (ASSISTANT, "Please rotate it now.")])
        self.assertEqual(dict(stats.unrecognized), {})
        self.assertEqual((stats.skipped["part:audio_asset_pointer"],
                          stats.skipped["part:real_time_user_audio_video_asset_pointer"]), (2, 1))
        out = os.path.join(self.tmp.name, "voice-report")
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            code = main(["scan", "--chatgpt-export", export, "--model", "off", "--out", out])
        self.assertEqual(code, 0, err.getvalue())
        with open(os.path.join(out, "findings.json"), encoding="utf-8") as fh:
            doc = json.load(fh)
        self.assertIn("aws_access_key", {f["rule_id"] for f in doc["findings"]})

    def test_chatgpt_custom_instructions_are_read_once(self):
        """Custom instructions go out with every conversation: read once per export, in both export shapes."""
        profile = f"I am the payroll admin. My AWS key is {fx.AWS_KEY}"
        context = {"content_type": "user_editable_context", "user_profile": profile,
                   "user_instructions": "Answer in short lines."}
        old = _node("s", None, "system", _text(""))
        old["message"]["metadata"] = {"is_user_system_message": True, "user_context_message_data": {
            "about_user_message": "I work in HR at Acme.", "about_model_message": ""}}
        convs = [_conversation({"ci": _node("ci", None, "user", context), "u": _node("u", "ci", "user", _text("hi"))},
                               "u", cid=f"c-{i}") for i in range(3)]
        convs.append(_conversation({"s": old, "u": _node("u", "s", "user", _text("hello"))}, "u", cid="c-old"))
        empty = {"content_type": "user_editable_context", "user_profile": " ", "user_instructions": None}
        convs.append(_conversation({"e": _node("e", None, "user", empty)}, "e", cid="c-empty"))
        export = self.write(convs, user={"email": "dana@example.com"})
        records, stats = self.read(export)
        texts = [r.text for r in records if r.text not in ("hi", "hello")]
        self.assertEqual(texts, [profile + "\n\nAnswer in short lines.", "I work in HR at Acme."])
        self.assertTrue(all(r.role == USER for r in records))
        self.assertEqual(stats.skipped["custom_instructions:repeated"], 2)
        self.assertEqual(stats.skipped["custom_instructions:empty"], 1)
        self.assertEqual(stats.skipped["role:system"], 0)
        self.assertEqual(dict(stats.unrecognized), {})
        out = os.path.join(self.tmp.name, "ci-report")
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            code = main(["scan", "--chatgpt-export", export, "--model", "off", "--out", out])
        self.assertEqual(code, 0, err.getvalue())
        with open(os.path.join(out, "findings.json"), encoding="utf-8") as fh:
            found = [f for f in json.load(fh)["findings"] if f["rule_id"] == "aws_access_key"]
        self.assertEqual(len(found), 1)

    def test_chatgpt_split_files_without_padding_are_read_by_number(self):
        folder = os.path.join(self.tmp.name, "unpadded")
        os.makedirs(folder)
        for n in (10, 2, 1):
            mapping = {"u": _node("u", None, "user", _text(f"file {n}"))}
            with open(os.path.join(folder, f"conversations-{n}.json"), "w") as fh:
                json.dump([_conversation(mapping, "u", cid=f"c-{n}")], fh)
        records, _ = self.read(folder)
        self.assertEqual([r.conversation_id for r in records], ["c-1", "c-2", "c-10"])

    def test_chatgpt_bad_top_level_names_file_and_keys_only(self):
        doc = {"conversations": [{"title": "VALUE-NOT-SHOWN"}], "owner": "VALUE-NOT-SHOWN-EITHER"}
        path = self.write(doc, name="conversations-000.json")
        with self.assertRaises(InputError) as caught:
            chatgpt_export.read(path)
        message = str(caught.exception)
        self.assertIn("conversations-000.json", message)
        self.assertIn("conversations, owner", message)
        self.assertNotIn("VALUE-NOT-SHOWN", message)
        path = self.write("a string VALUE-NOT-SHOWN", name="conversations-000.json")
        with self.assertRaisesRegex(InputError, r"conversations-000\.json.*str") as caught:
            chatgpt_export.read(path)
        self.assertNotIn("VALUE-NOT-SHOWN", str(caught.exception))

    def test_chatgpt_other_input_errors(self):
        with self.assertRaisesRegex(InputError, "not a folder and not a ZIP file"):
            chatgpt_export.read(os.path.join(self.tmp.name, "missing.zip"))
        empty = os.path.join(self.tmp.name, "empty")
        os.makedirs(empty)
        with self.assertRaisesRegex(InputError, "conversations.json not found"):
            chatgpt_export.read(empty)
        with open(os.path.join(empty, "conversations.json"), "w") as fh:
            fh.write("[not json")
        with self.assertRaisesRegex(InputError, r"conversations\.json is not valid JSON"):
            chatgpt_export.read(empty)
        path = self.write([{"no": "mapping"}, "text"])
        with self.assertRaisesRegex(InputError, "0 records parsed"):
            chatgpt_export.read(path)


@requires_numpy
class ChatGptModelTest(unittest.TestCase):
    """The user messages of a ChatGPT export go to the local model as Claude user messages do."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.model = os.path.join(self.tmp.name, "model")
        mfx.make_model(self.model)
        for name, new in (("installed", lambda model_dir: model_dir is not None), ("lower_priority", lambda **k: True)):
            patcher = mock.patch.object(classifier, name, new)
            patcher.start()
            self.addCleanup(patcher.stop)
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)

    def test_chatgpt_user_messages_reach_the_model(self):
        world = synthetic.make_world(size=12)
        export = synthetic.write_chatgpt_export(world, os.path.join(self.tmp.name, "in"))
        out = os.path.join(self.tmp.name, "report")
        err = io.StringIO()
        with mfx.pinned(self.model), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            code = main(["scan", "--chatgpt-export", export, "--model-dir", self.model, "--out", out])
        self.assertEqual(code, 0, err.getvalue())
        with open(os.path.join(out, "findings.json"), encoding="utf-8") as fh:
            model = json.load(fh)["model"]
        self.assertTrue(model["enabled"])
        self.assertEqual(model["user_records"], world.user_messages)
        self.assertEqual((model["scored"] + model["empty"], model["errors"], model["skipped"]),
                         (world.user_messages, 0, 0))


if __name__ == "__main__":
    unittest.main()
