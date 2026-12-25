#!/usr/bin/env python3
"""
Stage the translatable text of os-sso's XML files as PHP gettext() calls, for xgettext.

What opnsense/lang's collector reads in core and the official plugins: form <label> and
<help>, Menu VisibleName (or the tag), ACL <name>, and a model's <ValidationMessage>,
<BlankDesc> and <OptionValues>, and a dashboard widget's <translations>. One output line
per input line, each call on the line of
its element, so the .pot's references name the XML line the string came from.

    xml-strings.py <xml file> <staged output>
"""
import sys
import xml.parsers.expat


def php(text):
    return '"' + text.replace('\\', '\\\\').replace('"', '\\"').replace('$', '\\$').replace('\n', '\\n') + '"'


def main(source, target):
    with open(source, 'rb') as fh:
        data = fh.read()
    lines = [[] for _ in range(data.count(b'\n') + 2)]
    stack = []  # [tag, line, text parts, attributes]
    root = {}

    parser = xml.parsers.expat.ParserCreate()

    def start(tag, attrs):
        if not stack:
            root['tag'] = tag
        stack.append([tag, parser.CurrentLineNumber, [], attrs])
        kind = root['tag']
        if kind == 'menu' and len(stack) > 2 and 'visibility' not in attrs:
            lines[parser.CurrentLineNumber].append(attrs.get('VisibleName', tag))

    def end(tag):
        name, line, parts, _ = stack.pop()
        text = ''.join(parts)
        parent = stack[-1][0] if stack else ''
        kind = root['tag']
        wanted = (
            (kind == 'form' and name in ('label', 'help'))
            or (kind == 'acl' and name == 'name' and len(stack) == 2)
            or (kind == 'model' and name in ('ValidationMessage', 'BlankDesc'))
            or (kind == 'model' and parent == 'OptionValues')
            # Dashboard widget metadata: the dashboard runs each one through gettext().
            or (kind == 'metadata' and parent == 'translations')
        )
        if wanted and text.strip() != '':
            lines[line].append(text)

    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = lambda text: stack and stack[-1][2].append(text)
    parser.Parse(data, True)

    with open(target, 'w') as out:
        for calls in lines[1:]:
            out.write(('<?php ' + ' '.join('gettext(%s);' % php(t) for t in calls) + ' ?>') if calls else '')
            out.write('\n')


if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2])
