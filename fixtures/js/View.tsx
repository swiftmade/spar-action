import _ from 'lodash';

export const View = ({ html }: { html: string }) => (
  <>
    <div className="a" dangerouslySetInnerHTML={{ __html: html }} />{/* // expect: spar.js.html-from-variable */}
    <div dangerouslySetInnerHTML={{ __html: '<b>static</b>' }} />{/* // fine */}
    <p>{_.upperCase(html)}</p>
  </>
);
