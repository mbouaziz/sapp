/**
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 *
 * @format
 */

import React from 'react';
import ReactDOM from 'react-dom';
import {Layout} from 'antd';
import './index.css';
import Issues from './Issues';
import Traces from './Traces';
import Runs from './Runs';
import * as serviceWorker from './serviceWorker';
import {Route, BrowserRouter as Router} from 'react-router-dom';
import {
  ApolloClient,
  ApolloProvider,
  InMemoryCache,
  createHttpLink,
} from '@apollo/client';
import {FireFilled} from '@ant-design/icons';
import {useQuery, gql} from '@apollo/client';
import {Card, Modal, Typography} from 'antd';
import {LoadingOutlined} from '@ant-design/icons';

const {Header, Content, Footer} = Layout;
const {Text} = Typography;

export function selectLatestRunId(
  edges: ?$ReadOnlyArray<{node?: {run_id?: string | number}}>,
): number {
  let latest = -1;
  (edges || []).forEach(edge => {
    const parsed = Number(edge?.node?.run_id);
    if (Number.isFinite(parsed) && parsed > latest) {
      latest = parsed;
    }
  });
  return latest;
}

export function getBasePath(): string {
  return process.env.PUBLIC_URL || '';
}

export function getGraphqlUri(): string {
  if (process.env.NODE_ENV === 'development') {
    const port = process.env.REACT_APP_SAPP_SERVER_PORT ?? '13337';
    return `http://localhost:${port}/graphql`;
  }
  return `${getBasePath()}/graphql`;
}

const uri = getGraphqlUri();
if (process.env.NODE_ENV === 'development') {
  console.log('Using local server at', uri);
}
const client = new ApolloClient({
  link: createHttpLink({
    uri,
    credentials: 'same-origin',
    headers: {
      'X-Requested-With': 'XMLHttpRequest',
    },
  }),
  cache: new InMemoryCache(),
});

function IssuesForLatestRun(): React$Node {
  const RunsQuery = gql`
    query Run {
      runs {
        edges {
          node {
            run_id
            date
          }
        }
      }
    }
  `;

  const {loading, error} = useQuery(RunsQuery, {
    onCompleted: data => {
      const run_id = selectLatestRunId(data?.runs?.edges);
      if (run_id === -1) {
        Modal.error({
          title: 'Unable to load run data',
          content: 'No completed run found',
        });
        return;
      }
      window.location.assign(`${getBasePath()}/run/${run_id}`);
    },
  });

  if (error) {
    Modal.error({title: 'Unable to load run data', content: error.toString()});
  }

  if (loading) {
    return (
      <Card>
        <div style={{height: '12em', textAlign: 'center', paddingTop: '5em'}}>
          <Text type="secondary">
            <LoadingOutlined />
            <br />
            Loading latest run...
          </Text>
        </div>
      </Card>
    );
  }

  return null;
}

const routing = (
  <ApolloProvider client={client}>
    <Router basename={getBasePath()}>
      <Layout>
        <Header className="header">
          <div className="logo">
            <FireFilled style={{marginRight: '.2em'}} />
            SAPP
          </div>
        </Header>
        <Content>
          <div className="main">
            <Route exact path="/" component={IssuesForLatestRun} />
            <Route exact path="/runs/" component={Runs} />
            <Route exact path="/run/:run_id/" component={Issues} />
            <Route
              exact
              path="/run/:run_id/issue/:issue_instance_id"
              component={Traces}
            />
          </div>
        </Content>
        <Footer />
      </Layout>
    </Router>
  </ApolloProvider>
);

const rootElement = document.getElementById('root');
if (rootElement) {
  ReactDOM.render(routing, rootElement);
}

serviceWorker.unregister();
