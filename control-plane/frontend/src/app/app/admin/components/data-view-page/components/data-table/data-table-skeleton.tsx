export function DataTableSkeleton() {
  const numTabs = 3;
  const numCols = 3;
  const numRows = 5;
  return <div className="animate-pulse">
      <div id="filters-wrapper" className="w-full rounded-t-md border-x border-b border-t border-zinc-300 bg-zinc-50 shadow-lg dark:border-zinc-600 dark:bg-zinc-800">
        <div id="filters" className="p-3">
          <div>
            <div className="flex justify-between">
              <div className="flex gap-2">
                {[...Array(numTabs)].map((e, i) => <div key={i} className="h-8 w-16 rounded bg-zinc-200 dark:bg-zinc-600"></div>)}
              </div>
              <div className="flex">
                <div className="h-8 w-24 rounded bg-zinc-200 dark:bg-zinc-600"></div>
              </div>
            </div>
          </div>
        </div>
      </div>
      <div>
        <table className="w-full table-fixed overflow-hidden border-b border-l border-r border-zinc-300 bg-zinc-50 shadow-lg dark:border-zinc-600 dark:bg-zinc-800">
          <thead>
            <tr className="bg-zinc-100 dark:bg-zinc-700">
              {[...Array(numCols)].map((e, i) => <th className="px-3 py-1 text-left text-xs font-normal text-neutral-500" key={i}>
                  &nbsp;
                </th>)}
            </tr>
          </thead>
          <tbody>
            {[...Array(numRows)].map((e, idxRows) => <tr key={idxRows} className="border-t border-zinc-300 dark:border-zinc-600">
                {[...Array(numCols)].map((e, idxCols) => <td key={idxCols} className="px-3 py-5 text-sm">
                    <div className="flex flex-col gap-2">
                      <div className="flex flex-wrap gap-1">
                        <div className={`h-4 rounded-sm bg-zinc-200 dark:bg-zinc-600 ${idxRows % 2 ? "w-1/3" : "w-1/5"}`}></div>
                      </div>
                    </div>
                  </td>)}
              </tr>)}
          </tbody>
        </table>
      </div>
    </div>;
}