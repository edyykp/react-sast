import { Calculator } from './components/Calculator';
import { Comments } from './components/Comments';
import { Formatter } from './components/Formatter';
import { LinkCard } from './components/LinkCard';
import { Login } from './components/Login';
import { MessageBridge } from './components/MessageBridge';
import { Preview } from './components/Preview';
import { Redirect } from './components/Redirect';
import { ServerTools } from './components/ServerTools';
import { selfTest } from './lib/selftest';

export function App() {
  return (
    <main>
      <h1>react-sast demo</h1>
      <p>
        <strong>Intentionally vulnerable.</strong> Self-test: {selfTest()}
      </p>
      <Login />
      <Comments />
      <LinkCard />
      <Redirect />
      <Calculator />
      <Formatter />
      <Preview />
      <MessageBridge />
      <ServerTools />
    </main>
  );
}
