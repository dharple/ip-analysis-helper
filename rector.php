<?php

declare(strict_types=1);

use Rector\Config\RectorConfig;

return RectorConfig::configure()
    ->withPaths([
        __DIR__ . '/bin/convert',
        __DIR__ . '/data',
        __DIR__ . '/src',
    ])
    ->withImportNames(
        importShortClasses: false,
        removeUnusedImports: true,
    )
    ->withPreparedSets(
        deadCode: true,
        symfonyCodeQuality: true,
    )
    ->withFluentCallNewLine()
    ->withComposerBased(symfony: true);
